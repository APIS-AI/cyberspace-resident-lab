from unittest.mock import Mock
import pytest

from sprawl_light_client_runtime import HttpNodeTransport, SprawlLightClientRuntime
from test_sprawl_disconnect_intent import _runtime, _stub_login


@pytest.fixture
def signed_in(tmp_path, monkeypatch):
    runtime = _runtime(tmp_path)
    _stub_login(runtime)
    runtime._registry_request = lambda *a, **kw: {}
    runtime.publish_local_encryption_key = lambda **kw: None
    runtime.sync_inventory_skeleton = lambda: None
    runtime.connect()
    runtime._request = SprawlLightClientRuntime._request.__get__(runtime)
    try:
        yield runtime
    finally:
        runtime.close()


def test_failed_switch_keeps_original_destination(signed_in, monkeypatch):
    rt = signed_in
    original = rt.config.node_endpoint

    def unavailable(*args, **kwargs):
        raise RuntimeError("offline")

    monkeypatch.setattr(HttpNodeTransport, "request", unavailable)
    with pytest.raises(RuntimeError, match="offline"):
        rt.connect(node_endpoint="https://other.invalid")
    assert (
        rt.config.node_endpoint
        == rt.transport.node_url
        == rt._local_active_session()["node_url"]
        == original
    )


def test_wrong_destination_fails_before_io(signed_in, monkeypatch):
    rt = signed_in
    transport = HttpNodeTransport("https://other.invalid")
    transport.request = Mock(return_value={})
    rt.transport = transport
    with pytest.raises(RuntimeError, match="session_destination_mismatch"):
        SprawlLightClientRuntime.refresh_manifest(rt)
    with pytest.raises(RuntimeError, match="session_destination_mismatch"):
        rt._request(
            "POST",
            "/unused",
            {"auth_proof": rt._auth_proof(rt._local_active_session())},
        )
    transport.request.assert_not_called()


def test_relay_requires_current_destination(signed_in):
    rt = signed_in
    stale = {"destination_node_url": "https://other.invalid"}
    rt._active_relay_session = lambda: stale
    rt._relay_session_usable = lambda session: True
    rt.create_relay_session = Mock(return_value=stale)
    with pytest.raises(RuntimeError, match="session_destination_mismatch"):
        rt._ensure_relay_session()
    rt.create_relay_session.return_value = {
        "destination_node_url": rt.config.node_endpoint
    }
    assert rt._ensure_relay_session()["destination_node_url"] == rt.config.node_endpoint


def _candidate(transport, method, path, body=None, headers=None):
    if path == "/identities/ensure":
        return {"identity_id": "id-1"}
    if path == "/logins/challenge":
        return {"login_id": "second", "challenge": "synthetic"}
    if path == "/logins/second/complete":
        return {"login_id": "second", "session_token": "synthetic-second"}
    if path == "/manifest":
        return {"node_id": "node-2"}
    raise AssertionError(path)


def test_trust_refused_restores_prior_session(signed_in, monkeypatch):
    rt = signed_in
    old = rt.transport
    monkeypatch.setattr(HttpNodeTransport, "request", _candidate)
    rt._ensure_node_allowed = Mock(side_effect=RuntimeError("trust_refused"))
    with pytest.raises(RuntimeError, match="trust_refused"):
        rt.connect(node_endpoint="https://other.invalid")
    assert rt.transport is old
    assert rt._local_active_session()["node_url"] == old.node_url


def test_overlapping_heartbeat_cannot_cross_destinations(signed_in, monkeypatch):
    import threading
    from concurrent.futures import ThreadPoolExecutor

    rt = signed_in
    before = rt._local_active_session()
    rt._require_session = lambda: before
    started, release, renew = threading.Event(), threading.Event(), threading.Event()
    sent = []

    def fake(transport, method, path, body=None, headers=None):
        if path == "/identities/ensure":
            started.set()
            assert release.wait(4)
        if headers:
            sent.append(transport.node_url)
        return _candidate(transport, method, path, body, headers)

    monkeypatch.setattr(HttpNodeTransport, "request", fake)

    def heartbeat():
        renew.set()
        return rt.renew_presence()

    target = "https://other.invalid"
    with ThreadPoolExecutor(max_workers=2) as pool:
        switch = pool.submit(rt.connect, node_endpoint=target)
        assert started.wait(4)
        renewal = pool.submit(heartbeat)
        assert renew.wait(4)
        release.set()
        switch.result(timeout=5)
        with pytest.raises(RuntimeError, match="session_destination_mismatch"):
            renewal.result(timeout=5)
    assert not sent
    assert rt._local_active_session()["node_url"] == rt.transport.node_url == target
    assert rt._request(
        "GET",
        "/manifest",
        headers={
            "X-Sprawl-Login-Id": "second",
            "X-Sprawl-Session-Token": "synthetic-second",
        },
    )
    assert sent == [target]


def test_fresh_profile_can_visit_two_disposable_http_nodes(tmp_path, monkeypatch):
    """Drive the real HTTP transport with signed logins on ephemeral loopback ports."""
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from contextlib import ExitStack

    monkeypatch.setenv("no_proxy", "127.0.0.1")
    import secrets
    from sprawl_solana_wallet import verify_challenge
    seen = []
    keys = set()

    class Node(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.path == "/identities/ensure":
                self.server.key = body["public_key"]
                keys.add(self.server.key)
            if self.path.endswith("/complete"):
                verify_challenge(self.server.key, self.server.challenge, body["challenge_signed"])
            self.do_GET()

        def do_GET(self):
            label = self.server.label
            data = {
                "/identities/ensure": {"identity_id": "id-1"},
                "/logins/challenge": {"login_id": label, "challenge": self.server.challenge},
                f"/logins/{label}/complete": {
                    "login_id": label,
                    "session_token": "fixture-" + label,
                },
                "/manifest": {"node_id": label},
            }.get(self.path)
            if data is None:
                self.send_error(404)
                return
            if self.headers.get("X-Sprawl-Login-Id"):
                seen.append(
                    (
                        label,
                        self.headers["X-Sprawl-Login-Id"] == label,
                        self.headers.get("X-Sprawl-Session-Token")
                        == "fixture-" + label,
                    )
                )
            payload = json.dumps(data).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    with ExitStack() as stack:
        runtime = _runtime(tmp_path)
        stack.callback(runtime.close)
        # Only the node login and session transport are under test.
        runtime._reconcile_registry_identity_key = lambda **kw: None
        runtime._ensure_node_allowed = lambda manifest: None
        runtime._sync_registry_presence = lambda **kw: None
        runtime.refresh_rooms = lambda: None
        runtime._ensure_joined_default_room = lambda: None
        runtime.refresh_contextgate_capture = lambda **kw: {}
        runtime.get_status = lambda: {"connected": True, "session": None}
        runtime.publish_local_encryption_key = lambda **kwargs: None
        runtime.sync_inventory_skeleton = lambda: None
        runtime._registry_request = lambda *args, **kwargs: {}
        for label in ("first", "second"):
            server = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Node))
            server.label = label
            server.challenge = secrets.token_hex(32)
            worker = threading.Thread(
                target=server.serve_forever, args=(0.02,), daemon=True
            )
            worker.start()
            stack.callback(worker.join, 2)
            stack.callback(server.shutdown)
            endpoint = f"http://127.0.0.1:{server.server_port}"
            runtime.connect(node_endpoint=endpoint)
            assert runtime._local_active_session()["node_url"] == endpoint
            assert (
                SprawlLightClientRuntime.refresh_manifest(runtime)["node_id"] == label
            )
    assert len(keys) == 1
    assert set(seen) == {("first", True, True), ("second", True, True)}
