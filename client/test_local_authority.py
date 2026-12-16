"""Exercise local browser checks without a running server or a real account."""
from types import SimpleNamespace
from unittest.mock import Mock

from starlette.requests import Request

from sprawl_local_auth import _account_session_held, _loopback, _same_browser_origin


def request(host, peer="127.0.0.1", origin=None):
    headers = [(b"host", host.encode())]
    if origin:
        headers.append((b"origin", origin.encode()))
    return Request({"type": "http", "scheme": "http", "client": (peer, 14000), "headers": headers})


def test_local_browser_requires_local_peer_and_host():
    assert _loopback(request("localhost:9000"))
    assert _loopback(request("[::1]:9000", "::1"))
    assert not _loopback(request("example.invalid"))
    assert not _loopback(request("localhost", "192.0.2.1"))


def test_browser_origin_includes_port():
    assert _same_browser_origin(request("localhost:9000", origin="http://localhost:9000"))
    assert not _same_browser_origin(request("localhost:9000", origin="http://localhost:9001"))


def test_unknown_account_owner_blocks_actions():
    checker = Mock(side_effect=RuntimeError("status unavailable"))
    app = SimpleNamespace(state=SimpleNamespace(account_session_held=checker))
    assert _account_session_held(app, {"human_account": True}, "say")
    checker.assert_called_once()
