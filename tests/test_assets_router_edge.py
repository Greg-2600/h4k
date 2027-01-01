"""Offline edge-case tests for the assets router (issue #329).

``h4k/api/routers/assets.py`` is a stateless handoff surface: three POST
routes (``/api/assets/csv-delta``, ``/api/assets/csv-delta/digest`` and
``/api/assets/digest``) that diff or digest operator-supplied asset-inventory
CSV exports entirely in memory — no engagement store, no ids, no clock, no
network, no subprocess and no credential material.

The routes are diff/digest handoffs rather than CRUD, so the issue's
list/create/update/delete + unknown-id checklist maps onto what this router
actually offers: every route's request/response contract, unknown paths and
wrong methods (404/405), invalid payloads (400 for an unusable side, 422 for
a malformed request body), duplicate host rows, byte/row caps and the
read-only guarantee (identical input always yields identical output and
nothing is stored or contaminated between calls). Everything runs on a
minimal in-memory FastAPI app through TestClient, so the suite is
deterministic and hermetic.
"""

from __future__ import annotations

import csv
import io
from typing import Any

import pytest
import routers.assets as assets_router
from fastapi import FastAPI
from fastapi.testclient import TestClient
from services.asset_inventory import (
    INVENTORY_DIGEST_FILENAME,
    MAX_DIGEST_ROWS,
    MAX_INVENTORY_BYTES,
    MAX_INVENTORY_ROWS,
)
from services.asset_inventory_delta import (
    DIGEST_FILENAME,
    MAX_CSV_BYTES,
    MAX_CSV_ROWS,
)

COLUMNS = ["host", "os", "verified_access"]


def _csv(rows: list[dict[str, Any]], columns: list[str] | None = None) -> str:
    cols = columns or COLUMNS
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(cols)
    for row in rows:
        writer.writerow([row.get(col, "") for col in cols])
    return buffer.getvalue()


def _host(host: str, **kwargs: Any) -> dict[str, Any]:
    row = {
        "host": host,
        "os": "Linux",
        "verified_access": "no",
    }
    row.update(kwargs)
    return row


@pytest.fixture()
def client() -> TestClient:
    """Minimal in-memory app: only the assets router, no store or lifespan."""
    app = FastAPI()
    app.include_router(assets_router.router)
    return TestClient(app)


# ---- POST /api/assets/csv-delta --------------------------------------------


def test_csv_delta_reports_added_removed_changed(client: TestClient) -> None:
    before = _csv([_host("10.0.0.5"), _host("10.0.0.6"), _host("10.0.0.8")])
    after = _csv(
        [
            _host("10.0.0.5", verified_access="yes"),
            _host("10.0.0.7"),
            _host("10.0.0.8"),
        ]
    )

    r = client.post("/api/assets/csv-delta", json={"before": before, "after": after})

    assert r.status_code == 200, r.text
    body = r.json()
    # The response contract is stable regardless of the input.
    assert set(body) == {
        "fmt",
        "before",
        "after",
        "count_delta",
        "added",
        "removed",
        "changed_rows",
        "added_count",
        "removed_count",
        "changed_count",
        "unchanged_count",
        "changed",
        "verified_access_changes",
        "duplicates",
        "errors",
        "error_count",
        "errors_truncated",
    }
    assert body["fmt"] == "json"
    assert body["before"] == {"hosts": 3, "columns": COLUMNS}
    assert body["after"] == {"hosts": 3, "columns": COLUMNS}
    assert body["count_delta"] == 0
    assert body["changed"] is True
    assert body["added_count"] == 1 and body["removed_count"] == 1
    assert body["changed_count"] == 1 and body["unchanged_count"] == 1
    assert [row["host"] for row in body["added"]] == ["10.0.0.7"]
    assert [row["host"] for row in body["removed"]] == ["10.0.0.6"]
    assert body["changed_rows"][0]["host"] == "10.0.0.5"
    assert body["verified_access_changes"] == [
        {"host": "10.0.0.5", "before": "no", "after": "yes"}
    ]
    assert body["errors"] == [] and body["error_count"] == 0


def test_csv_delta_empty_body_and_null_sides(client: TestClient) -> None:
    empty = client.post("/api/assets/csv-delta", json={})
    assert empty.status_code == 200, empty.text
    assert empty.json()["changed"] is False
    assert empty.json()["before"] == {"hosts": 0, "columns": []}
    assert empty.json()["after"] == {"hosts": 0, "columns": []}
    assert empty.json()["count_delta"] == 0

    explicit = client.post(
        "/api/assets/csv-delta", json={"before": None, "after": None}
    )
    assert explicit.status_code == 200
    assert explicit.json() == empty.json()

    # A whitespace-only side is an empty export, not an error.
    blank = client.post(
        "/api/assets/csv-delta", json={"before": " \r\n\t", "after": None}
    )
    assert blank.status_code == 200
    assert blank.json()["before"]["hosts"] == 0

    one = _csv([_host("10.0.0.5")])
    added = client.post("/api/assets/csv-delta", json={"before": None, "after": one})
    assert added.status_code == 200 and added.json()["added_count"] == 1
    removed = client.post("/api/assets/csv-delta", json={"before": one, "after": None})
    assert removed.status_code == 200 and removed.json()["removed_count"] == 1


def test_csv_delta_duplicate_rows_keep_first_and_are_counted(
    client: TestClient,
) -> None:
    before = "\r\n".join(
        [
            "host,os,verified_access",
            "10.0.0.5,Linux,no",
            "10.0.0.5,Windows,yes",
            "10.0.0.6,Debian,no",
        ]
    )
    after = "\r\n".join(
        [
            "host,os,verified_access",
            "10.0.0.5,Debian,yes",
            "10.0.0.5,Ubuntu,no",
            "10.0.0.7,Fedora,no",
        ]
    )

    r = client.post("/api/assets/csv-delta", json={"before": before, "after": after})

    assert r.status_code == 200, r.text
    body = r.json()
    assert body["before"]["hosts"] == body["after"]["hosts"] == 2
    assert body["duplicates"] == {
        "before": {"entries": 1, "hosts": ["10.0.0.5"]},
        "after": {"entries": 1, "hosts": ["10.0.0.5"]},
    }
    # The first row of each duplicate pair wins the comparison.
    assert body["changed_rows"][0] == {
        "host": "10.0.0.5",
        "changes": [
            {"column": "os", "before": "Linux", "after": "Debian"},
            {"column": "verified_access", "before": "no", "after": "yes"},
        ],
    }
    assert [row["host"] for row in body["added"]] == ["10.0.0.7"]
    assert [row["host"] for row in body["removed"]] == ["10.0.0.6"]


def test_csv_delta_malformed_rows_are_reported_not_fatal(client: TestClient) -> None:
    text = "\r\n".join(
        [
            "host,os",
            ",Missing",
            "10.0.0.5,Linux,extra",
            "10.0.0.6,Ubuntu",
        ]
    )

    r = client.post("/api/assets/csv-delta", json={"after": text})

    assert r.status_code == 200, r.text
    body = r.json()
    assert body["error_count"] == 2
    assert body["errors"] == [
        "after[0]: host required",
        "after[1]: more cells than the header",
    ]
    assert body["errors_truncated"] is False
    assert [row["host"] for row in body["added"]] == ["10.0.0.6"]


def test_csv_delta_invalid_payloads(client: TestClient) -> None:
    # An envelope without content and a non-string content are unusable sides.
    for payload in (
        {"before": {"entries": []}, "after": None},
        {"before": {"content": 5}, "after": None},
    ):
        r = client.post("/api/assets/csv-delta", json=payload)
        assert r.status_code == 400, payload
        assert "must be CSV text or an object with content" in r.json()["detail"]

    # A missing key column is rejected before any diff happens.
    missing = client.post("/api/assets/csv-delta", json={"before": "os\r\nLinux\r\n"})
    assert missing.status_code == 400
    assert "missing required column" in missing.json()["detail"]

    # Wrong JSON types and a missing body never reach the route logic.
    assert (
        client.post(
            "/api/assets/csv-delta", json={"before": [], "after": None}
        ).status_code
        == 422
    )
    assert client.post("/api/assets/csv-delta", json={"before": 5}).status_code == 422
    assert client.post("/api/assets/csv-delta").status_code == 422
    assert client.post("/api/assets/csv-delta", json=[1, 2]).status_code == 422


def test_csv_delta_byte_and_row_caps_are_rejected(client: TestClient) -> None:
    too_big = client.post(
        "/api/assets/csv-delta", json={"before": "x" * (MAX_CSV_BYTES + 1)}
    )
    assert too_big.status_code == 400
    assert f"exceeds {MAX_CSV_BYTES} bytes" in too_big.json()["detail"]

    rows = [_host(f"10.0.0.{i % 250}") for i in range(MAX_CSV_ROWS + 1)]
    too_many = client.post("/api/assets/csv-delta", json={"after": _csv(rows)})
    assert too_many.status_code == 400
    assert f"exceeds {MAX_CSV_ROWS} rows" in too_many.json()["detail"]


def test_csv_delta_parser_error_is_a_400(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_args: Any, **_kwargs: Any) -> Any:
        raise csv.Error("field larger than field limit")

    monkeypatch.setattr(csv, "DictReader", boom)
    r = client.post(
        "/api/assets/csv-delta", json={"before": "host,os\r\n10.0.0.5,Linux\r\n"}
    )
    assert r.status_code == 400
    assert "CSV is malformed" in r.json()["detail"]


def test_csv_delta_is_deterministic_and_stores_nothing(client: TestClient) -> None:
    payload_a = {"before": _csv([_host("10.0.0.5")]), "after": None}
    payload_b = {"before": None, "after": _csv([_host("10.0.0.9", os="Windows")])}

    first = client.post("/api/assets/csv-delta", json=payload_a)
    other = client.post("/api/assets/csv-delta", json=payload_b)
    again = client.post("/api/assets/csv-delta", json=payload_a)

    assert first.status_code == other.status_code == again.status_code == 200
    # Read-only contract: no state is kept between calls, so replaying a
    # payload after a different one yields byte-identical output.
    assert first.json() == again.json()
    assert other.json()["added_count"] == 1


# ---- POST /api/assets/csv-delta/digest --------------------------------------


def test_delta_digest_route_reports_movement(client: TestClient) -> None:
    before = _csv([_host("10.0.0.5"), _host("10.0.0.6")])
    after = _csv([_host("10.0.0.5", verified_access="yes"), _host("10.0.0.7")])

    r = client.post(
        "/api/assets/csv-delta/digest", json={"before": before, "after": after}
    )

    assert r.status_code == 200, r.text
    body = r.json()
    assert set(body) == {
        "markdown",
        "filename",
        "changed",
        "added_count",
        "removed_count",
        "changed_count",
        "verified_access_changes_count",
        "count_delta",
    }
    assert body["filename"] == DIGEST_FILENAME
    assert body["changed"] is True
    assert body["added_count"] == 1 and body["removed_count"] == 1
    assert body["changed_count"] == 1
    assert body["verified_access_changes_count"] == 1
    assert body["count_delta"] == 0
    assert body["markdown"].startswith("# Asset inventory retest digest\n")
    assert "| 10.0.0.5 | no | yes |" in body["markdown"]
    # The digest is deterministic: the same inputs render the same Markdown.
    again = client.post(
        "/api/assets/csv-delta/digest", json={"before": before, "after": after}
    )
    assert again.json()["markdown"] == body["markdown"]


def test_delta_digest_route_empty_body_and_duplicates(client: TestClient) -> None:
    empty = client.post("/api/assets/csv-delta/digest", json={})
    assert empty.status_code == 200, empty.text
    body = empty.json()
    assert body["filename"] == DIGEST_FILENAME
    assert body["changed"] is False
    assert body["added_count"] == body["removed_count"] == body["changed_count"] == 0
    assert body["verified_access_changes_count"] == 0
    assert body["count_delta"] == 0
    assert "No hosts added." in body["markdown"]
    assert "No hosts removed." in body["markdown"]
    assert "No hosts changed." in body["markdown"]

    dup_text = "\r\n".join(
        [
            "host,os",
            "10.0.0.5,Linux",
            "10.0.0.5,Windows",
        ]
    )
    dup = client.post("/api/assets/csv-delta/digest", json={"after": dup_text})
    assert dup.status_code == 200, dup.text
    assert "- Before: 0 duplicate row(s)" in dup.json()["markdown"]
    assert "- After: 1 duplicate row(s)" in dup.json()["markdown"]


def test_delta_digest_route_invalid_payloads(client: TestClient) -> None:
    missing = client.post(
        "/api/assets/csv-delta/digest", json={"before": "os\r\nLinux\r\n"}
    )
    assert missing.status_code == 400
    assert "missing required column" in missing.json()["detail"]

    bad_shape = client.post(
        "/api/assets/csv-delta/digest", json={"before": {"entries": []}}
    )
    assert bad_shape.status_code == 400
    assert "must be CSV text or an object with content" in bad_shape.json()["detail"]

    assert client.post("/api/assets/csv-delta/digest").status_code == 422
    assert (
        client.post(
            "/api/assets/csv-delta/digest", json={"before": [], "after": None}
        ).status_code
        == 422
    )


# ---- POST /api/assets/digest -------------------------------------------------


def test_inventory_digest_route_empty_inventory_and_default_label(
    client: TestClient,
) -> None:
    r = client.post("/api/assets/digest", json={})
    assert r.status_code == 200, r.text
    body = r.json()
    assert set(body) == {
        "fmt",
        "markdown",
        "filename",
        "label",
        "count",
        "verified",
        "with_services",
        "open_services",
        "shared_hosts",
        "share_count",
        "returned",
        "truncated",
        "skipped_rows",
        "duplicates",
        "read_only",
    }
    assert body["fmt"] == "md"
    assert body["filename"] == INVENTORY_DIGEST_FILENAME
    assert body["label"] == ""
    assert body["count"] == 0
    assert body["returned"] == 0 and body["truncated"] is False
    assert body["read_only"] is True
    # Without a label the title carries no em-dash suffix and no Label line.
    assert body["markdown"].startswith("# Asset inventory digest\n")
    assert "- Label:" not in body["markdown"]
    assert "No hosts recorded." in body["markdown"]

    none = client.post("/api/assets/digest", json={"inventory": None})
    assert none.status_code == 200
    assert none.json() == body


def test_inventory_digest_route_label_is_rendered_and_validated(
    client: TestClient,
) -> None:
    rows = [{"host": "10.0.0.5", "open_service_count": 1}]
    labeled = client.post(
        "/api/assets/digest", json={"inventory": rows, "label": "acme lab"}
    )
    assert labeled.status_code == 200, labeled.text
    body = labeled.json()
    assert body["label"] == "acme lab"
    assert body["count"] == 1
    assert body["markdown"].startswith("# Asset inventory digest — acme lab\n")
    assert "- Label: `acme lab`" in body["markdown"]

    # A label is a cell like any other: pipes and backticks are tamed.
    tamed = client.post("/api/assets/digest", json={"inventory": [], "label": "a|b`c"})
    assert tamed.status_code == 200
    assert "a\\|b'c" in tamed.json()["markdown"]

    # A non-string label never reaches the route logic.
    assert (
        client.post(
            "/api/assets/digest", json={"inventory": [], "label": 5}
        ).status_code
        == 422
    )


def test_inventory_digest_route_duplicates_skipped_rows_and_dropped_fields(
    client: TestClient,
) -> None:
    inventory = [
        {"host": "10.0.0.5", "os": "Linux", "password": "sup3r-secret"},
        {"host": "10.0.0.5", "os": "Windows"},  # duplicate host
        {"os": "Linux"},  # no host -> skipped
        "not-an-object",  # skipped
    ]

    r = client.post("/api/assets/digest", json={"inventory": inventory})

    assert r.status_code == 200, r.text
    body = r.json()
    assert body["count"] == 1
    assert body["duplicates"] == {"entries": 1, "hosts": ["10.0.0.5"]}
    assert body["skipped_rows"] == 2
    assert "## Skipped rows (2)" in body["markdown"]
    assert "- rows[2]: host required" in body["markdown"]
    assert "- rows[3]: not an object" in body["markdown"]
    assert "- Duplicate rows skipped: 1" in body["markdown"]
    # Stray credential material on an input row never leaves the route.
    assert "sup3r-secret" not in r.text
    assert "password" not in r.text


def test_inventory_digest_route_caps_rendered_rows(client: TestClient) -> None:
    inventory = [
        {"host": f"10.0.0.{i}", "open_service_count": 1}
        for i in range(MAX_DIGEST_ROWS + 5)
    ]

    r = client.post("/api/assets/digest", json={"inventory": inventory})

    assert r.status_code == 200, r.text
    body = r.json()
    assert body["count"] == MAX_DIGEST_ROWS + 5
    assert body["returned"] == MAX_DIGEST_ROWS
    assert body["truncated"] is True
    assert "5 more row(s) omitted" in body["markdown"]


def test_inventory_digest_route_caps_and_bad_shapes(client: TestClient) -> None:
    too_big = client.post(
        "/api/assets/digest", json={"inventory": "x" * (MAX_INVENTORY_BYTES + 1)}
    )
    assert too_big.status_code == 400
    assert f"exceeds {MAX_INVENTORY_BYTES} bytes" in too_big.json()["detail"]

    too_many_rows = client.post(
        "/api/assets/digest",
        json={
            "inventory": [
                {"host": f"10.0.0.{i}"} for i in range(MAX_INVENTORY_ROWS + 1)
            ]
        },
    )
    assert too_many_rows.status_code == 400
    assert f"exceeds {MAX_INVENTORY_ROWS} rows" in too_many_rows.json()["detail"]

    too_many_csv = client.post(
        "/api/assets/digest",
        json={
            "inventory": "host,os\r\n" + "10.0.0.5,Linux\r\n" * (MAX_INVENTORY_ROWS + 1)
        },
    )
    assert too_many_csv.status_code == 400
    assert f"exceeds {MAX_INVENTORY_ROWS} rows" in too_many_csv.json()["detail"]

    # An envelope without content is an unusable inventory shape.
    no_content = client.post("/api/assets/digest", json={"inventory": {"rows": []}})
    assert no_content.status_code == 400
    assert "must be asset-inventory CSV text" in no_content.json()["detail"]

    # Wrong JSON types and a missing body never reach the route logic.
    assert client.post("/api/assets/digest", json={"inventory": 5}).status_code == 422
    assert client.post("/api/assets/digest").status_code == 422


# ---- Unknown paths and wrong methods -----------------------------------------


def test_unknown_paths_and_wrong_methods(client: TestClient) -> None:
    # Every route is POST-only; other methods are rejected, not routed.
    for path in (
        "/api/assets/csv-delta",
        "/api/assets/csv-delta/digest",
        "/api/assets/digest",
    ):
        assert client.get(path).status_code == 405, path
        assert client.delete(path).status_code == 405, path

    # The router is stateless: it has no ids and no other routes, so anything
    # else under the prefix is a plain 404.
    assert client.post("/api/assets", json={}).status_code == 404
    assert client.post("/api/assets/unknown", json={}).status_code == 404
    assert client.post("/api/assets/csv-delta/123", json={}).status_code == 404
    assert client.get("/api/assets/123").status_code == 404
