"""Offline IoT/OT assessment pack: creds + Modbus/S7 + BACnet/MQTT + CoAP/SIP.

Backlog #90 keeps the analysis half deterministic and offline. A caller
supplies observations already gathered by lab tooling, and this module
normalizes them into a per-protocol inventory:

* IoT device metadata plus a curated default-credential match;
* read-only Modbus and S7 request plans (writes are refused, never sent);
* passive BACnet/MQTT object, subscription and message metadata;
* CoAP probe plans (GET only) and opt-in SIP enumeration plans (OPTIONS only).

Every network-facing action lives behind a pluggable :class:`ProbeRunner`; the
only shipped runner is a receipt-only stub that never opens a socket, reads a
file or touches the clock. Credential passwords are only used for an in-memory
comparison and are never echoed, returned or ledgered. Sandbox mode returns a
canned result. Ledger entries cover default logins, exposed OT protocols and
anonymous brokers/subscriptions on each device host only when it is in scope.
"""

from __future__ import annotations

from typing import Any, cast

LIMITATIONS = (
    "Offline IoT/OT assessment aid only: device metadata, credential "
    "candidates, Modbus/S7 requests, BACnet/MQTT observations and CoAP/SIP "
    "targets are supplied by the operator. No packet is sent, no device is "
    "contacted, no file is read or written, no socket or clock is touched and "
    "no model, live LLM or third-party dataset is used. Modbus/S7 writes are "
    "refused at the planning stage; only read-style function codes are "
    "accepted. Credential matching uses a small curated default table authored "
    "for this project, is not an authentication attempt, and never echoes or "
    "ledgers password values. Ledger entries flag risks on each labeled host "
    "only when it is in scope."
)

MAX_ITEMS = 500
MAX_TEXT = 200
VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

CWE_BY_KIND = {
    "default_credential": "CWE-1392",
    "exposed_ot_protocol": "CWE-306",
    "anonymous_broker": "CWE-306",
    "anonymous_service": "CWE-306",
}

READ_FUNCTIONS = {
    1: "coils",
    2: "discrete_inputs",
    3: "holding_registers",
    4: "input_registers",
}
WRITE_FUNCTIONS = {
    5: "write_single_coil",
    6: "write_single_register",
    15: "write_multiple_coils",
    16: "write_multiple_registers",
}
OT_PROTOCOLS = ("modbus", "s7", "bacnet", "coap", "mqtt")

DEFAULT_CREDENTIALS: tuple[dict[str, str], ...] = (
    {
        "vendor": "generic-printer",
        "product": "printer",
        "username": "admin",
        "password": "admin",
    },
    {
        "vendor": "generic-printer",
        "product": "printer",
        "username": "admin",
        "password": "password",
    },
    {
        "vendor": "generic-camera",
        "product": "camera",
        "username": "admin",
        "password": "admin",
    },
    {
        "vendor": "generic-camera",
        "product": "camera",
        "username": "admin",
        "password": "12345",
    },
    {
        "vendor": "generic-camera",
        "product": "camera",
        "username": "root",
        "password": "root",
    },
    {
        "vendor": "generic-router",
        "product": "router",
        "username": "admin",
        "password": "admin",
    },
    {
        "vendor": "generic-router",
        "product": "router",
        "username": "root",
        "password": "root",
    },
    {
        "vendor": "generic-plc",
        "product": "plc",
        "username": "admin",
        "password": "admin",
    },
)


def _text(value: Any, limit: int = MAX_TEXT) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _first(source: dict[str, Any], *names: str) -> Any:
    for name in names:
        value = source.get(name)
        if value not in (None, ""):
            return value
    return ""


def _as_list(value: Any, field: str) -> list[Any]:
    if value is None or value == "":
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple, set)):
        if len(value) > MAX_ITEMS:
            raise ValueError(f"at most {MAX_ITEMS} {field} entries are accepted")
        return list(value)
    raise ValueError(f"{field} must be a list")


def _int(value: Any, field: str, default: int | None = None) -> int | None:
    if value in (None, "") and default is not None:
        return default
    if isinstance(value, bool):
        raise ValueError(f"{field} must be an integer")
    try:
        number = int(str(value).strip(), 10)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} must be an integer") from exc
    if number < 0:
        raise ValueError(f"{field} must be non-negative")
    return number


def _bool(value: Any, default: bool = False) -> bool:
    if value in (None, ""):
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _host(item: dict[str, Any], default: str = "") -> str:
    return _text(_first(item, "host", "ip", "address"), 100) or default


def normalize_devices(raw: Any) -> list[dict[str, Any]]:
    """Normalize supplied IoT/OT device observations; no probe is performed."""
    devices: list[dict[str, Any]] = []
    for index, item in enumerate(_as_list(raw, "devices")):
        if not isinstance(item, dict):
            raise ValueError(f"devices[{index}] must be an object")
        protocols = [
            _text(value, 40).lower()
            for value in _as_list(
                _first(item, "protocols", "services"), "devices.protocols"
            )
            if _text(value, 40)
        ]
        devices.append(
            {
                "host": _host(item),
                "vendor": _text(_first(item, "vendor", "manufacturer"), 100),
                "product": _text(_first(item, "product", "model", "device"), 100),
                "kind": _text(_first(item, "kind", "type", "category"), 60).lower(),
                "protocols": sorted(set(protocols)),
                "ports": sorted(
                    {
                        number
                        for number in (
                            _int(value, "devices.ports", 0)
                            for value in _as_list(
                                _first(item, "ports", "open_ports"), "devices.ports"
                            )
                        )
                        if number
                    }
                ),
                "anonymous": _bool(item.get("anonymous")),
            }
        )
    return devices


def match_credentials(
    raw: Any, devices: list[dict[str, Any]] | None = None
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Match supplied credentials against the curated default table offline.

    A password is used only for the comparison and is never returned. Credits
    with `success` explicitly false are ignored (not a working default login).
    """
    devices_by_host = {row["host"]: row for row in devices or [] if row["host"]}
    hits: list[dict[str, Any]] = []
    issues: list[dict[str, Any]] = []
    for index, item in enumerate(_as_list(raw, "credentials")):
        if not isinstance(item, dict):
            raise ValueError(f"credentials[{index}] must be an object")
        username = _text(_first(item, "username", "user", "login"), 100)
        password = _text(_first(item, "password", "pass"), 200)
        if not username:
            issues.append(
                {
                    "code": "missing_username",
                    "severity": "INFO",
                    "detail": f"credentials[{index}] has no username; ignored",
                }
            )
            continue
        host = _host(item)
        device = devices_by_host.get(host, {})
        vendor = _text(_first(item, "vendor", "manufacturer"), 100) or device.get(
            "vendor", ""
        )
        product = _text(_first(item, "product", "model"), 100) or device.get(
            "product", ""
        )
        matched = None
        for row in DEFAULT_CREDENTIALS:
            if row["username"] != username or row["password"] != password:
                continue
            if vendor and row["vendor"].lower() not in vendor.lower():
                continue
            if product and row["product"].lower() not in product.lower():
                continue
            matched = row
            break
        if matched is None:
            continue
        if item.get("success") is False:
            continue
        hits.append(
            {
                "host": host,
                "username": username,
                "vendor": vendor or matched["vendor"],
                "product": product or matched["product"],
                "default": True,
            }
        )
    return hits, issues


def normalize_modbus(raw: Any) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Validate Modbus requests; only read-style function codes are allowed."""
    requests: list[dict[str, Any]] = []
    issues: list[dict[str, Any]] = []
    for index, item in enumerate(_as_list(raw, "modbus")):
        if not isinstance(item, dict):
            raise ValueError(f"modbus[{index}] must be an object")
        function = cast(
            int,
            _int(_first(item, "function", "function_code", "fc"), "modbus.function"),
        )
        address = (
            _int(_first(item, "address", "start", "offset"), "modbus.address", 0) or 0
        )
        count = (
            _int(_first(item, "count", "length", "quantity"), "modbus.count", 1) or 1
        )
        host = _host(item)
        if function in READ_FUNCTIONS:
            requests.append(
                {
                    "host": host,
                    "unit": _int(item.get("unit"), "modbus.unit", 1) or 1,
                    "function": function,
                    "kind": READ_FUNCTIONS[function],
                    "mode": "read",
                    "allowed": True,
                    "address": address,
                    "count": count,
                }
            )
            continue
        label = WRITE_FUNCTIONS.get(function, "unsupported")
        if function in WRITE_FUNCTIONS:
            issues.append(
                {
                    "code": "write_refused",
                    "severity": "MEDIUM",
                    "host": host,
                    "detail": f"Modbus {label} request refused (read-only pack)",
                }
            )
        else:
            issues.append(
                {
                    "code": "unsupported_function",
                    "severity": "INFO",
                    "host": host,
                    "detail": f"Modbus function {function} is not supported",
                }
            )
        requests.append(
            {
                "host": host,
                "unit": _int(item.get("unit"), "modbus.unit", 1) or 1,
                "function": function,
                "kind": label,
                "mode": "write",
                "allowed": False,
                "address": address,
                "count": count,
            }
        )
    return requests, issues


def normalize_s7(raw: Any) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Validate S7 requests; write requests are refused, reads are planned."""
    requests: list[dict[str, Any]] = []
    issues: list[dict[str, Any]] = []
    for index, item in enumerate(_as_list(raw, "s7")):
        if not isinstance(item, dict):
            raise ValueError(f"s7[{index}] must be an object")
        host = _host(item)
        write = _bool(_first(item, "write", "mode_write"))
        area = _text(_first(item, "area", "memory_area"), 20).upper() or "DB"
        if area not in ("DB", "I", "Q", "M", "T", "C"):
            raise ValueError("s7.area must be one of DB/I/Q/M/T/C")
        if write:
            issues.append(
                {
                    "code": "write_refused",
                    "severity": "MEDIUM",
                    "host": host,
                    "detail": "S7 write request refused (read-only pack)",
                }
            )
        requests.append(
            {
                "host": host,
                "area": area,
                "db": _int(_first(item, "db", "db_number"), "s7.db", 0) or 0,
                "start": _int(_first(item, "start", "offset"), "s7.start", 0) or 0,
                "length": _int(_first(item, "length", "count"), "s7.length", 1) or 1,
                "mode": "write" if write else "read",
                "allowed": not write,
            }
        )
    return requests, issues


def normalize_bacnet(raw: Any) -> dict[str, Any]:
    """Normalize passive BACnet object/subscription observations."""
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("bacnet must be an object")
    objects = []
    for item in _as_list(raw.get("objects"), "bacnet.objects"):
        if isinstance(item, str):
            item = {"name": item}
        if not isinstance(item, dict):
            continue
        objects.append(
            {
                "device": _int(_first(item, "device", "device_id"), "bacnet.device", 0)
                or 0,
                "object_type": _text(_first(item, "object_type", "type"), 60),
                "instance": _int(
                    _first(item, "instance", "object_id"), "bacnet.instance", 0
                )
                or 0,
                "name": _text(_first(item, "name", "object_name"), MAX_TEXT),
            }
        )
    subscriptions = []
    for item in _as_list(raw.get("subscriptions"), "bacnet.subscriptions"):
        if not isinstance(item, dict):
            continue
        subscriptions.append(
            {
                "object_type": _text(_first(item, "object_type", "type"), 60),
                "instance": _int(
                    _first(item, "instance", "object_id"), "bacnet.instance", 0
                )
                or 0,
                "cov": _bool(item.get("cov"), True),
            }
        )
    return {
        "objects": objects,
        "subscriptions": subscriptions,
        "passive": True,
    }


def normalize_mqtt(raw: Any) -> dict[str, Any]:
    """Normalize passive MQTT subscriptions/messages; payloads are ignored."""
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("mqtt must be an object")
    subscriptions = []
    for item in _as_list(raw.get("subscriptions"), "mqtt.subscriptions"):
        if isinstance(item, str):
            item = {"topic": item}
        if not isinstance(item, dict):
            continue
        topic = _text(_first(item, "topic", "filter"), MAX_TEXT)
        if not topic:
            continue
        subscriptions.append(
            {
                "topic": topic,
                "qos": _int(item.get("qos"), "mqtt.qos", 0) or 0,
            }
        )
    messages = []
    for item in _as_list(raw.get("messages"), "mqtt.messages"):
        if not isinstance(item, dict):
            continue
        messages.append(
            {
                "topic": _text(_first(item, "topic", "filter"), MAX_TEXT),
                "bytes": _int(_first(item, "bytes", "size", "length"), "mqtt.bytes", 0)
                or 0,
            }
        )
    return {
        "subscriptions": subscriptions,
        "messages": messages,
        "anonymous": _bool(raw.get("anonymous")),
        "passive": True,
    }


def normalize_coap(raw: Any) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Plan CoAP discovery probes; only GET is allowed and nothing is sent."""
    probes: list[dict[str, Any]] = []
    issues: list[dict[str, Any]] = []
    for index, item in enumerate(_as_list(raw, "coap")):
        if isinstance(item, str):
            item = {"host": item}
        if not isinstance(item, dict):
            raise ValueError(f"coap[{index}] must be an object")
        host = _host(item)
        method = _text(item.get("method"), 10).upper() or "GET"
        allowed = method == "GET"
        if not allowed:
            issues.append(
                {
                    "code": "method_refused",
                    "severity": "MEDIUM",
                    "host": host,
                    "detail": f"CoAP {method} probe refused (GET only)",
                }
            )
        probes.append(
            {
                "host": host,
                "path": _text(_first(item, "path", "uri"), MAX_TEXT)
                or "/.well-known/core",
                "method": method,
                "allowed": allowed,
                "sent": False,
            }
        )
    return probes, issues


def normalize_sip(raw: Any) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Plan opt-in SIP OPTIONS enumeration; disabled by default, never sent."""
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("sip must be an object")
    enabled = _bool(raw.get("enabled"))
    targets = []
    issues: list[dict[str, Any]] = []
    for item in _as_list(raw.get("targets"), "sip.targets"):
        if isinstance(item, str):
            item = {"host": item}
        if not isinstance(item, dict):
            continue
        host = _host(item)
        if not host:
            continue
        targets.append(
            {"host": host, "method": "OPTIONS", "allowed": enabled, "sent": False}
        )
    if targets and not enabled:
        issues.append(
            {
                "code": "opt_in_required",
                "severity": "INFO",
                "detail": "SIP enumeration is opt-in; set enabled=true to plan OPTIONS",
            }
        )
    method = _text(raw.get("method"), 10).upper() or "OPTIONS"
    if method != "OPTIONS":
        issues.append(
            {
                "code": "method_refused",
                "severity": "MEDIUM",
                "detail": f"SIP {method} enumeration refused (OPTIONS only)",
            }
        )
        for target in targets:
            target["allowed"] = False
    return {"enabled": enabled, "targets": targets}, issues


class ProbeRunner:
    """Pluggable network runner; the shipped stub never sends anything."""

    name = "stub"
    protocols = ("modbus", "s7", "bacnet", "mqtt", "coap", "sip")

    def plan(self, protocol: str, target: dict[str, Any]) -> dict[str, Any]:
        return {
            "protocol": protocol,
            "target": _text(_first(target, "host", "topic", "path"), MAX_TEXT),
            "executed": False,
            "sent": False,
            "status": "stub",
            "output": {},
        }


def _findings(
    devices: list[dict[str, Any]],
    credentials: list[dict[str, Any]],
    mqtt: dict[str, Any],
    sip: dict[str, Any],
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for hit in credentials:
        rows.append(
            {
                "kind": "default_credential",
                "host": hit["host"],
                "name": hit["username"],
                "severity": "HIGH",
                "reference": f"{hit['vendor']}/{hit['product']}",
                "detail": (
                    f"default {hit['vendor']}/{hit['product']} credential for "
                    f"user {hit['username']} works"
                )[:400],
            }
        )
    for device in devices:
        ot = sorted(set(device["protocols"]) & set(OT_PROTOCOLS))
        if ot:
            rows.append(
                {
                    "kind": "exposed_ot_protocol",
                    "host": device["host"],
                    "name": ",".join(ot),
                    "severity": "HIGH",
                    "reference": device["product"]
                    or device["vendor"]
                    or device["host"],
                    "detail": (
                        f"IoT/OT protocols exposed without an authentication gate: "
                        f"{', '.join(ot)}"
                    )[:400],
                }
            )
        if device["anonymous"]:
            rows.append(
                {
                    "kind": "anonymous_service",
                    "host": device["host"],
                    "name": device["product"] or device["kind"] or "device",
                    "severity": "HIGH",
                    "reference": device["vendor"] or device["host"],
                    "detail": "device service allows anonymous access"[:400],
                }
            )
    if mqtt["anonymous"]:
        rows.append(
            {
                "kind": "anonymous_broker",
                "host": "",
                "name": "mqtt",
                "severity": "HIGH",
                "reference": "mqtt",
                "detail": "MQTT broker accepts anonymous subscribe"[:400],
            }
        )
    if sip["enabled"]:
        for target in sip["targets"]:
            rows.append(
                {
                    "kind": "sip_enumeration",
                    "host": target["host"],
                    "name": "OPTIONS",
                    "severity": "LOW",
                    "reference": "sip",
                    "detail": "SIP OPTIONS enumeration planned (opt-in, not sent)"[
                        :400
                    ],
                }
            )
    return rows


def analyze(
    devices: Any = None,
    credentials: Any = None,
    modbus: Any = None,
    s7: Any = None,
    bacnet: Any = None,
    mqtt: Any = None,
    coap: Any = None,
    sip: Any = None,
    runner: Any = None,
) -> dict[str, Any]:
    """Normalize supplied IoT/OT observations offline; nothing is sent."""
    if not any((devices, credentials, modbus, s7, bacnet, mqtt, coap, sip)):
        raise ValueError("at least one IoT/OT observation section is required")
    collector = runner or ProbeRunner()
    normalized_devices = normalize_devices(devices)
    cred_hits, issues = match_credentials(credentials, normalized_devices)
    modbus_requests, modbus_issues = normalize_modbus(modbus)
    s7_requests, s7_issues = normalize_s7(s7)
    bacnet_data = normalize_bacnet(bacnet)
    mqtt_data = normalize_mqtt(mqtt)
    coap_probes, coap_issues = normalize_coap(coap)
    sip_data, sip_issues = normalize_sip(sip)
    issues.extend(modbus_issues)
    issues.extend(s7_issues)
    issues.extend(coap_issues)
    issues.extend(sip_issues)

    runs: list[dict[str, Any]] = []
    for protocol, rows in (
        ("modbus", modbus_requests),
        ("s7", s7_requests),
        ("bacnet", bacnet_data["objects"]),
        ("mqtt", mqtt_data["subscriptions"]),
        ("coap", coap_probes),
        ("sip", sip_data["targets"]),
    ):
        for row in rows:
            run = collector.plan(protocol, row)
            if not isinstance(run, dict):
                raise ValueError(f"{protocol} runner result must be an object")
            runs.append(run)

    findings = _findings(normalized_devices, cred_hits, mqtt_data, sip_data)
    counts = dict.fromkeys(VALID_SEVERITIES, 0)
    for finding in findings:
        counts[finding["severity"]] += 1
    summary = {
        "devices": len(normalized_devices),
        "credentials": len(cred_hits),
        "modbus_requests": len(modbus_requests),
        "modbus_allowed": sum(1 for row in modbus_requests if row["allowed"]),
        "s7_requests": len(s7_requests),
        "s7_allowed": sum(1 for row in s7_requests if row["allowed"]),
        "bacnet_objects": len(bacnet_data["objects"]),
        "bacnet_subscriptions": len(bacnet_data["subscriptions"]),
        "mqtt_subscriptions": len(mqtt_data["subscriptions"]),
        "coap_probes": len(coap_probes),
        "sip_targets": len(sip_data["targets"]),
        "findings": len(findings),
        "by_severity": counts,
        "issues": len(issues),
        "runner_stub": True,
        "packets_sent": sum(1 for run in runs if run.get("sent")),
    }
    return {
        "devices": normalized_devices,
        "credentials": cred_hits,
        "modbus": modbus_requests,
        "s7": s7_requests,
        "bacnet": bacnet_data,
        "mqtt": mqtt_data,
        "coap": coap_probes,
        "sip": sip_data,
        "runner": {
            "name": _text(getattr(collector, "name", "stub"), 40) or "stub",
            "stub": True,
            "runs": runs,
        },
        "findings": findings,
        "issues": issues,
        "summary": summary,
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def to_ledger(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Ledger IoT/OT findings on each finding host (scope-checked by caller)."""
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for finding in result.get("findings") or []:
        kind = _text(finding.get("kind"), 60) or "iot_ot"
        name = _text(finding.get("name"), 200) or "unknown"
        target_host = _text(finding.get("host"), 100) or host
        key = (target_host, f"iot-ot: {kind}: {name}"[:200])
        if key in seen:
            continue
        seen.add(key)
        severity = finding.get("severity")
        rows.append(
            {
                "host": target_host,
                "name": key[1],
                "severity": severity if severity in VALID_SEVERITIES else "MEDIUM",
                "cwe": CWE_BY_KIND.get(kind, "CWE-306"),
                "module": "iot-ot",
                "reference": _text(finding.get("reference"), 200),
                "detail": _text(finding.get("detail"), 400),
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Deterministic canned IoT/OT result for sandbox mode and CI."""
    result = analyze(
        devices=[
            {
                "host": "10.10.10.40",
                "vendor": "generic-printer",
                "product": "printer",
                "kind": "printer",
                "protocols": ["http", "modbus"],
                "ports": [80, 502],
            },
            {
                "host": "10.10.10.41",
                "vendor": "generic-camera",
                "product": "camera",
                "kind": "camera",
                "protocols": ["rtsp"],
                "ports": [554],
            },
        ],
        credentials=[
            {
                "host": "10.10.10.40",
                "username": "admin",
                "password": "admin",
                "success": True,
            }
        ],
        modbus=[
            {"host": "10.10.10.40", "unit": 1, "function": 3, "address": 0, "count": 4}
        ],
        s7=[{"host": "10.10.10.42", "area": "DB", "db": 1, "start": 0, "length": 2}],
        bacnet={
            "objects": [{"device": 1001, "object_type": "analogInput", "instance": 1}],
            "subscriptions": [{"object_type": "analogInput", "instance": 1}],
        },
        mqtt={
            "subscriptions": [{"topic": "lab/#", "qos": 0}],
            "anonymous": True,
        },
        coap=[{"host": "10.10.10.40", "path": "/.well-known/core"}],
        sip={"enabled": True, "targets": [{"host": "10.10.10.43"}]},
    )
    result["sandbox"] = True
    return result
