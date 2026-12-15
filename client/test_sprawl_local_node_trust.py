from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sprawl_light_client_runtime import SprawlLightClientRuntime


def _host_is_local(host: str) -> bool:
    runtime = SprawlLightClientRuntime.__new__(SprawlLightClientRuntime)
    return runtime._host_is_local(host)


def test_loopback_hosts_are_local() -> None:
    assert _host_is_local("localhost") is True
    assert _host_is_local("127.0.0.1") is True
    assert _host_is_local("127.8.8.8") is True
    assert _host_is_local("::1") is True


def test_unspecified_and_private_lan_hosts_are_not_local() -> None:
    assert _host_is_local("0.0.0.0") is False
    assert _host_is_local("10.1.2.3") is False
    assert _host_is_local("172.16.0.1") is False
    assert _host_is_local("172.31.255.255") is False
    assert _host_is_local("192.168.1.20") is False
    assert _host_is_local("8.8.8.8") is False
    assert _host_is_local("") is False
    assert _host_is_local("node.example") is False
