"""Approve a specific direct HTTPS destination locally after operator review."""
import argparse
import ipaddress
import os
from pathlib import Path
import socket
import sys
from dataclasses import replace
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sprawl_light_client_runtime import HttpNodeTransport, SprawlLightClientRuntime
from sprawl_search_catalog import listed_node


def approve(client, node_id, endpoint):
    node = client.lookup_registry_node(node_id)
    advertised = node.get("endpoint", "").rstrip("/")
    if advertised.startswith("wss://"):
        advertised = "https://" + advertised[6:]
    url = urlsplit(endpoint)
    if (not listed_node(node) or node.get("node_id") != node_id or advertised != endpoint
            or node.get("public_access_mode") != "direct" or url.scheme != "https"
            or not url.hostname or url.username is not None or url.query or url.fragment
            or "\\" in endpoint or "%" in endpoint or ".." in url.path.split("/")):
        raise SystemExit("Expected a listed direct node and its exact HTTPS endpoint.")
    for result in socket.getaddrinfo(url.hostname, url.port or 443):
        if not ipaddress.ip_address(result[4][0]).is_global:
            raise SystemExit("The destination is not a public address.")
    manifest = HttpNodeTransport(endpoint).request("GET", "/manifest")
    if manifest.get("node", {}).get("node_id") != node_id:
        raise SystemExit("Node ID mismatch.")
    client.config = replace(client.config, node_endpoint=endpoint)
    client._save_manifest(manifest)
    client.trust_node(trusted=True, reason="Operator approved direct HTTPS travel")
    print("Trusted", node_id, endpoint)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("node_id")
    parser.add_argument("endpoint")
    args = parser.parse_args()
    runtime = SprawlLightClientRuntime.from_config(os.environ["SPRAWL_CLIENT_CONFIG"])
    try:
        approve(runtime, args.node_id, args.endpoint.rstrip("/"))
    finally:
        runtime.close()
