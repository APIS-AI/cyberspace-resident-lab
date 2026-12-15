from sprawl_light_client_runtime import SprawlLightClientRuntime


def resident():
    client = object.__new__(SprawlLightClientRuntime)
    client._require_session = lambda: {"identity_id": "reader"}
    return client


def test_registry_names_and_active_badges_without_wallet():
    client = resident()
    client.lookup_registry_identity = lambda _: {
        "available_last_names": [{"last_name": "Example", "is_displayed": True}],
        "active_badge_id": "sun",
        "badges": [{"status": "active", "badge": {
            "status": "active", "badge_id": "sun", "glyph": "☀"
        }}, {"status": "expired"}],
    }
    result = client.name_holdings()
    assert result["source"] == "registry"
    assert result["last_name"] == "Example"
    assert [item["key"] for item in result["holdings"]] == ["Example", "☀"]
    assert result["logo_icons"][0]["is_displayed"]


def test_registry_unavailable_is_distinct_from_empty_holdings():
    client = resident()

    def offline(_):
        raise OSError("offline")

    client.lookup_registry_identity = offline
    result = client.name_holdings()
    assert not result["registry_available"]
    assert not result["reachable"]
