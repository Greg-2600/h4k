"""Offline import of an ``nmap -oX`` scan into the engagement asset graph.

This is deliberately parser-only: no nmap process, socket, file read or clock.
The operator pastes (or uploads) XML that a previous scan produced and the
result is folded through the store's own scope check, so an out-of-scope host
is skipped and reported exactly like ``ingest_scan``.

The scan router's ``_parse_nmap_xml`` helper is regex-based and only handles
IPv4 host blocks from a raw ``stdout`` string. This module uses the stdlib XML
parser instead so IPv6 hosts, MAC/vendor rows, nested ``osmatch`` and service
product/version/extrainfo are honoured. Both paths end in the same
``EngagementStore`` upserts.

The input is size-capped and entity declarations are refused before parsing,
so the stdlib ElementTree parser is appropriate for this bounded document.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET  # nosec B405
from typing import Any

from services.engagement import EngagementStore

# An nmap XML export is a small text document. Cap it so a pasted report cannot
# pin the worker on a pathological input; real scans of /16s stay well below.
MAX_XML_BYTES = 8 * 1024 * 1024
MAX_HOSTS = 20_000

# ``<!DOCTYPE nmaprun>`` is normal. A DOCTYPE with an internal subset can
# declare entities (billion laughs / external entity attempts), so refuse it
# rather than hand it to ElementTree.
_ENTITY_RE = re.compile(r"<!ENTITY", re.IGNORECASE)
_DOCTYPE_SUBSET_RE = re.compile(r"<!DOCTYPE[^>]*\[", re.IGNORECASE | re.DOTALL)


class NmapImportError(ValueError):
    """Raised when the supplied document is not a usable nmap XML export."""


def _text(value: Any) -> str:
    return " ".join(str(value or "").split())


def _host_address(host_el: ET.Element) -> tuple[str | None, str | None]:
    """Return (primary address, mac address) for an nmap ``<host>`` element."""
    ipv4 = None
    ipv6 = None
    mac = None
    for addr_el in host_el.findall("address"):
        addr = _text(addr_el.get("addr"))
        kind = _text(addr_el.get("addrtype")).lower()
        if not addr:
            continue
        if kind == "ipv4" and ipv4 is None:
            ipv4 = addr
        elif kind == "ipv6" and ipv6 is None:
            ipv6 = addr
        elif kind == "mac" and mac is None:
            mac = addr
    return ipv4 or ipv6, mac


def _service_version(svc_el: ET.Element | None) -> str | None:
    if svc_el is None:
        return None
    parts = [
        _text(svc_el.get(key))
        for key in ("product", "version", "extrainfo")
        if _text(svc_el.get(key))
    ]
    return " ".join(parts) or None


def parse_nmap_xml(xml_text: str) -> list[dict[str, Any]]:
    """Parse one nmap XML export into host dictionaries.

    Each entry is ``{ip, mac, vendor, hostname, os, status, services}`` where a
    service is ``{port, proto, state, service, version}``. Nothing is written
    to the store here, so the parser stays trivially testable offline.
    """
    if not isinstance(xml_text, str) or not xml_text.strip():
        raise NmapImportError("empty nmap XML")
    if len(xml_text.encode("utf-8")) > MAX_XML_BYTES:
        raise NmapImportError(
            f"nmap XML exceeds the {MAX_XML_BYTES // (1024 * 1024)} MiB limit"
        )
    if _ENTITY_RE.search(xml_text) or _DOCTYPE_SUBSET_RE.search(xml_text):
        raise NmapImportError("nmap XML must not declare entities")

    try:
        # The input is size-capped and entity declarations were refused above.
        root = ET.fromstring(xml_text)  # nosec B314
    except ET.ParseError as exc:
        raise NmapImportError(f"invalid nmap XML: {exc}") from exc
    if root.tag != "nmaprun":
        raise NmapImportError("not an nmap XML export (root must be <nmaprun>)")

    host_els = root.findall("host")
    if len(host_els) > MAX_HOSTS:
        raise NmapImportError(f"nmap XML exceeds the {MAX_HOSTS} host limit")

    hosts: list[dict[str, Any]] = []
    for host_el in host_els:
        ip, mac = _host_address(host_el)
        if not ip:
            continue

        status_el = host_el.find("status")
        status = (
            _text(status_el.get("state")).lower() if status_el is not None else "up"
        )

        hostname = None
        hostname_el = host_el.find("hostnames/hostname")
        if hostname_el is not None:
            hostname = _text(hostname_el.get("name")) or None

        vendor = None
        for addr_el in host_el.findall("address"):
            if _text(addr_el.get("addrtype")).lower() == "mac":
                vendor = _text(addr_el.get("vendor")) or None
                break

        os_name = None
        osmatch_el = host_el.find("os/osmatch")
        if osmatch_el is not None:
            os_name = _text(osmatch_el.get("name")) or None
        if not os_name:
            osclass_el = host_el.find("os/osclass")
            if osclass_el is not None:
                os_name = _text(osclass_el.get("osfamily")) or None

        services: list[dict[str, Any]] = []
        for port_el in host_el.findall("ports/port"):
            port_raw = _text(port_el.get("portid"))
            if not port_raw.isdigit():
                continue
            state_el = port_el.find("state")
            state = (
                _text(state_el.get("state")).lower()
                if state_el is not None
                else "unknown"
            )
            svc_el = port_el.find("service")
            services.append(
                {
                    "port": int(port_raw),
                    "proto": _text(port_el.get("protocol")).lower() or "tcp",
                    "state": state or "unknown",
                    "service": (
                        _text(svc_el.get("name")) if svc_el is not None else None
                    ),
                    "version": _service_version(svc_el),
                }
            )

        hosts.append(
            {
                "ip": ip,
                "mac": mac,
                "vendor": vendor,
                "hostname": hostname,
                "os": os_name,
                "status": status,
                "services": services,
            }
        )
    return hosts


def import_nmap_xml(
    store: EngagementStore, engagement_id: str, xml_text: str
) -> dict[str, Any]:
    """Fold a pasted ``nmap -oX`` export into an engagement.

    Scope is enforced by the store, exactly like a live scan ingest: an
    out-of-scope host is skipped, counted and reported, never recorded. Open
    services are upserted, so re-importing the same scan adds nothing new.
    """
    if not store.get_engagement(engagement_id):
        raise ValueError("unknown engagement")

    parsed = parse_nmap_xml(xml_text)
    added = {"assets": 0, "services": 0}
    skipped_out_of_scope: list[str] = []
    skipped_down: list[str] = []

    for host in parsed:
        addr = host["ip"]
        if host["status"] == "down":
            skipped_down.append(addr)
            continue
        if not store.in_scope(engagement_id, addr):
            skipped_out_of_scope.append(addr)
            continue
        added["assets"] += store.upsert_asset(
            engagement_id,
            addr,
            os=host["os"],
            vendor=host["vendor"],
        )
        for svc in host["services"]:
            if svc["state"] != "open":
                continue
            if store.upsert_service(
                engagement_id,
                addr,
                {
                    "port": svc["port"],
                    "service": svc["service"],
                    "version": svc["version"],
                },
            ):
                added["services"] += 1

    store.touch(engagement_id)
    return {
        "engagement_id": engagement_id,
        "parsed_hosts": len(parsed),
        "added": added,
        "skipped_out_of_scope": sorted(set(skipped_out_of_scope)),
        "skipped_down": sorted(set(skipped_down)),
    }
