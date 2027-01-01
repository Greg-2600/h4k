# Deterministic offline edge-case tests for scripts/torrent_tracker.py (#346).
#
# No sockets are ever opened: the HTTPServer in main() is swapped for a fake
# and Handler.do_GET is driven directly on a bare instance whose
# send_response/send_header/end_headers/send_error are recorded stubs writing
# into an in-memory wfile. The module is re-imported per test via importlib
# so the Handler class attributes (peer, serve_dir) start clean. Covers
# announce query parsing, missing/malformed info_hash and peer_id, compact
# vs bencode vs json peer encodings, the "bencoded error response" shape the
# tracker does (and does not) produce, malformed peer specs, .torrent file
# serving, and the argparse wiring in main().
from __future__ import annotations

import importlib.util
import io
import json
import socket
import struct
import sys
from pathlib import Path

import pytest

TRACKER_PATH = Path(__file__).resolve().parents[1] / "scripts" / "torrent_tracker.py"

DEFAULT_PEER = "127.0.0.1:6881"
DEFAULT_COMPACT = socket.inet_aton("127.0.0.1") + struct.pack(">H", 6881)


def _load_tracker():
    """Fresh import of scripts/torrent_tracker.py (never executed as main)."""
    spec = importlib.util.spec_from_file_location(
        "torrent_tracker_under_test", TRACKER_PATH
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_handler(mod, path):
    """A Handler instance wired for direct calls with no socket behind it."""
    handler = mod.Handler.__new__(mod.Handler)
    handler.path = path
    handler.wfile = io.BytesIO()
    handler.status_codes = []
    handler.headers = []
    handler.errors = []
    handler.send_response = lambda code: handler.status_codes.append(code)
    handler.send_header = lambda name, value: handler.headers.append((name, value))
    handler.end_headers = lambda: None
    handler.send_error = lambda code: handler.errors.append(code)
    handler.log_message = lambda *args: None
    return handler


def _announce(mod, monkeypatch, query="", peer=DEFAULT_PEER, style=None):
    """Drive one GET /announce through do_GET with TRACKER_STYLE controlled."""
    if style is None:
        monkeypatch.delenv("TRACKER_STYLE", raising=False)
    else:
        monkeypatch.setenv("TRACKER_STYLE", style)
    mod.Handler.peer = peer
    handler = _make_handler(mod, "/announce" + (("?" + query) if query else ""))
    handler.do_GET()
    return handler


# --- announce parameter parsing -----------------------------------------


def test_compact_default_returns_single_seeder_peer(modules, monkeypatch):
    handler = _announce(modules, monkeypatch)
    assert handler.status_codes == [200]
    assert handler.wfile.getvalue() == DEFAULT_COMPACT
    headers = dict(handler.headers)
    assert headers["Content-Type"] == "text/plain"
    assert int(headers["Content-Length"]) == len(DEFAULT_COMPACT)


def test_interval_echoed_by_bencode_and_json_styles(modules, monkeypatch):
    peer = "10.20.30.40:8080"
    bencode_body = _announce(
        modules, monkeypatch, query="interval=120", peer=peer, style="bencode"
    ).wfile.getvalue()
    assert bencode_body.startswith(b"d8:intervali120e5:peers6:")
    json_body = _announce(
        modules, monkeypatch, query="interval=120", peer=peer, style="json"
    ).wfile.getvalue()
    payload = json.loads(json_body)
    assert payload == {
        "interval": 120,
        "peers": [{"ip": "10.20.30.40", "port": 8080}],
    }


def test_interval_defaults_to_sixty_when_absent(modules, monkeypatch):
    body = _announce(modules, monkeypatch, style="bencode").wfile.getvalue()
    assert body.startswith(b"d8:intervali60e5:peers6:")


def test_duplicate_interval_parameter_first_wins(modules, monkeypatch):
    body = _announce(
        modules, monkeypatch, query="interval=10&interval=20", style="bencode"
    ).wfile.getvalue()
    assert body.startswith(b"d8:intervali10e5:peers6:")


def test_blank_interval_parameter_falls_back_to_default(modules, monkeypatch):
    # parse_qs drops blank values, so the handler sees no interval at all.
    body = _announce(
        modules, monkeypatch, query="interval=", style="bencode"
    ).wfile.getvalue()
    assert body.startswith(b"d8:intervali60e5:peers6:")


def test_announce_prefix_also_matches_deeper_paths(modules, monkeypatch):
    # do_GET matches with startswith("/announce"), so sub-paths still answer.
    for path in ("/announce", "/announceXYZ", "/announce/extra"):
        monkeypatch.delenv("TRACKER_STYLE", raising=False)
        modules.Handler.peer = DEFAULT_PEER
        handler = _make_handler(modules, path)
        handler.do_GET()
        assert handler.status_codes == [200], path
        assert handler.wfile.getvalue() == DEFAULT_COMPACT, path


def test_root_path_is_not_an_announce_and_404s(modules, monkeypatch, tmp_path):
    monkeypatch.delenv("TRACKER_STYLE", raising=False)
    modules.Handler.serve_dir = str(tmp_path)
    handler = _make_handler(modules, "/")
    handler.do_GET()
    assert handler.status_codes == []
    assert handler.errors == [404]


# --- missing / malformed info_hash and peer_id --------------------------


@pytest.mark.parametrize(
    "query",
    [
        "",  # no announce parameters at all
        "info_hash=%01%02",  # peer_id missing
        "peer_id=-PY0001-20byteslong!",  # info_hash missing
        "info_hash=zz!!not-hex&peer_id=short",  # both malformed
        "info_hash=%zz&peer_id=%ff",  # percent junk
        "info_hash=%01%02&peer_id=&interval=abc",  # blank peer_id, junk interval
    ],
)
def test_tracker_ignores_bad_announce_params_and_still_answers(
    modules, monkeypatch, query
):
    # The tracker never validates info_hash/peer_id: it hands out its one
    # configured seeder regardless. These tests pin that current behavior.
    handler = _announce(modules, monkeypatch, query=query)
    assert handler.status_codes == [200]
    assert handler.wfile.getvalue() == DEFAULT_COMPACT


def test_announce_body_never_echoes_request_parameters(modules, monkeypatch):
    handler = _announce(
        modules, monkeypatch, query="info_hash=SECRET&peer_id=SNEAKY&interval=999"
    )
    body = handler.wfile.getvalue()
    assert len(body) == 6  # compact peers carry no interval or metadata
    assert b"SECRET" not in body
    assert b"SNEAKY" not in body


# --- compact / bencode / json peer encodings -----------------------------


def test_compact_encoding_is_ipv4_plus_big_endian_port(modules, monkeypatch):
    handler = _announce(modules, monkeypatch, peer="192.0.2.7:4321")
    body = handler.wfile.getvalue()
    assert body == socket.inet_aton("192.0.2.7") + struct.pack(">H", 4321)
    assert len(body) == 6


@pytest.mark.parametrize(
    ("style", "expected"),
    [
        ("compact", "compact"),
        ("COMPACT", "compact"),
        ("", "compact"),  # empty TRACKER_STYLE falls back to compact
        ("bencode", "bencode"),
        ("BeNcodE", "bencode"),  # style lookup is lowercased
        ("yaml", "json"),  # anything else falls through to the JSON branch
    ],
)
def test_style_env_selects_encoding_case_insensitively(
    modules, monkeypatch, style, expected
):
    handler = _announce(modules, monkeypatch, style=style)
    body = handler.wfile.getvalue()
    if expected == "compact":
        assert body == DEFAULT_COMPACT
        assert dict(handler.headers)["Content-Type"] == "text/plain"
    elif expected == "bencode":
        assert body.startswith(b"d8:intervali60e5:peers6:")
        assert body.endswith(b"ee")
        assert dict(handler.headers)["Content-Type"] == "text/plain"
    else:
        assert dict(handler.headers)["Content-Type"] == "application/json"
        assert json.loads(body)["peers"][0]["ip"] == "127.0.0.1"


def test_bencode_style_exact_body(modules, monkeypatch):
    peer = "10.20.30.40:8080"
    handler = _announce(
        modules, monkeypatch, query="interval=900", peer=peer, style="bencode"
    )
    body = handler.wfile.getvalue()
    expected = (
        b"d8:intervali900e5:peers6:"
        + socket.inet_aton("10.20.30.40")
        + struct.pack(">H", 8080)
        + b"ee"
    )
    assert body == expected
    assert handler.status_codes == [200]


def test_json_style_port_is_a_raw_number(modules, monkeypatch):
    # The port is spliced into the JSON verbatim, so it parses as a number.
    payload = json.loads(
        _announce(
            modules, monkeypatch, peer="192.0.2.9:1234", style="json"
        ).wfile.getvalue()
    )
    assert payload["peers"][0] == {"ip": "192.0.2.9", "port": 1234}


def test_malformed_interval_is_embedded_verbatim(modules, monkeypatch):
    # A non-numeric interval is not validated; compact ignores it entirely,
    # the other styles echo the raw string (json output is then not valid
    # JSON -- current behavior, pinned here).
    compact = _announce(modules, monkeypatch, query="interval=abc").wfile.getvalue()
    assert compact == DEFAULT_COMPACT
    bencode_body = _announce(
        modules, monkeypatch, query="interval=abc", style="bencode"
    ).wfile.getvalue()
    assert bencode_body.startswith(b"d8:intervaliabc")
    assert bencode_body.endswith(b"ee")
    json_body = _announce(
        modules, monkeypatch, query="interval=abc", style="json"
    ).wfile.getvalue()
    assert b'"interval":abc' in json_body
    with pytest.raises(json.JSONDecodeError):
        json.loads(json_body)


# --- bencoded (failure) error responses ----------------------------------


def test_bencode_style_never_emits_a_failure_response(modules, monkeypatch):
    # BEP 48 failure responses (d14:failure reason...e) are not implemented:
    # even requests a stricter tracker would reject get peers and a 200.
    handler = _announce(modules, monkeypatch, query="", style="bencode")
    body = handler.wfile.getvalue()
    assert handler.status_codes == [200]
    assert b"failure" not in body
    assert b"reason" not in body


def test_bencode_shell_stays_well_formed_with_malformed_interval(modules, monkeypatch):
    handler = _announce(modules, monkeypatch, query="interval=%20%20", style="bencode")
    body = handler.wfile.getvalue()
    assert body.startswith(b"d8:intervali")
    assert b"e5:peers6:" in body
    assert body.endswith(b"ee")
    assert handler.status_codes == [200]


# --- malformed peer specs -------------------------------------------------


@pytest.mark.parametrize(
    ("peer", "exc"),
    [
        ("not.an.ip:6881", OSError),  # unparseable IPv4 host
        (":6881", OSError),  # empty host
        ("127.0.0.1", ValueError),  # missing port -> int("")
        ("127.0.0.1:abc", ValueError),  # non-numeric port
        ("127.0.0.1:70000", struct.error),  # port out of uint16 range
    ],
)
def test_malformed_peer_spec_raises_before_any_response(
    modules, monkeypatch, peer, exc
):
    handler = _make_handler(modules, "/announce")
    modules.Handler.peer = peer
    monkeypatch.delenv("TRACKER_STYLE", raising=False)
    with pytest.raises(exc):
        handler.do_GET()
    assert handler.status_codes == []
    assert handler.wfile.getvalue() == b""


# --- .torrent file serving -------------------------------------------------


def test_serves_torrent_from_serve_dir_by_basename(modules, monkeypatch, tmp_path):
    monkeypatch.delenv("TRACKER_STYLE", raising=False)
    payload = b"d8:namei12:lab-file.torrente"
    (tmp_path / "lab.torrent").write_bytes(payload)
    modules.Handler.serve_dir = str(tmp_path)
    handler = _make_handler(modules, "/downloads/lab.torrent")
    handler.do_GET()
    assert handler.status_codes == [200]
    assert handler.wfile.getvalue() == payload
    headers = dict(handler.headers)
    assert headers["Content-Type"] == "application/x-bittorrent"
    assert int(headers["Content-Length"]) == len(payload)


def test_serves_basename_of_traversal_style_path(modules, monkeypatch, tmp_path):
    # os.path.basename collapses "../" components, so a traversal request can
    # only ever resolve to a direct child of serve_dir (current behavior).
    monkeypatch.delenv("TRACKER_STYLE", raising=False)
    (tmp_path / "outside.torrent").write_bytes(b"d4:namee")
    modules.Handler.serve_dir = str(tmp_path)
    handler = _make_handler(modules, "/../../outside.torrent")
    handler.do_GET()
    assert handler.status_codes == [200]
    assert handler.wfile.getvalue() == b"d4:namee"


def test_missing_file_answers_404_without_reading(modules, monkeypatch, tmp_path):
    monkeypatch.delenv("TRACKER_STYLE", raising=False)
    modules.Handler.serve_dir = str(tmp_path)
    handler = _make_handler(modules, "/nope.torrent")
    handler.do_GET()
    assert handler.errors == [404]
    assert handler.status_codes == []


# --- main() wiring (no real socket) ----------------------------------------


def _fake_server_factory(mod, monkeypatch):
    made = []

    class FakeServer:
        def __init__(self, addr, handler):
            self.addr = addr
            self.handler = handler
            self.serving = False
            made.append(self)

        def serve_forever(self):
            self.serving = True

    monkeypatch.setattr(mod, "HTTPServer", FakeServer)
    return made


def test_main_parses_args_and_binds_without_serving(monkeypatch, capsys):
    mod = _load_tracker()
    made = _fake_server_factory(mod, monkeypatch)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "torrent_tracker.py",
            "--host",
            "127.0.0.1",
            "--port",
            "9911",
            "--peer",
            "192.0.2.7:4321",
            "--dir",
            "/tmp/labdir",
        ],
    )
    assert mod.main() == 0
    assert len(made) == 1
    assert made[0].addr == ("127.0.0.1", 9911)
    assert made[0].handler is mod.Handler
    assert made[0].serving is True
    assert mod.Handler.peer == "192.0.2.7:4321"
    assert mod.Handler.serve_dir == "/tmp/labdir"
    assert "[tracker] listening on 127.0.0.1:9911" in capsys.readouterr().out


def test_main_defaults(monkeypatch, capsys):
    mod = _load_tracker()
    made = _fake_server_factory(mod, monkeypatch)
    monkeypatch.setattr(sys, "argv", ["torrent_tracker.py"])
    assert mod.main() == 0
    assert made[0].addr == ("0.0.0.0", 6883)
    assert mod.Handler.peer == "127.0.0.1:6881"
    assert mod.Handler.serve_dir == "."
    capsys.readouterr()


def test_log_message_prefixes_with_tracker_tag(capsys):
    mod = _load_tracker()
    mod.Handler.log_message(None, "request %s %s", "GET", "/announce")
    assert capsys.readouterr().out == "[tracker] request GET /announce\n"


@pytest.fixture
def modules():
    return _load_tracker()
