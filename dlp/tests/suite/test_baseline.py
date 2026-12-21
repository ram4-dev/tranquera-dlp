from harness.run import run_all
from harness.scenarios import SCENARIOS

PRIVATE = [s for s in SCENARIOS if s != "plain-request"]


async def test_passthrough_leaks_in_every_expected_channel():
    results = {r.scenario: r for r in await run_all(["passthrough"])}
    for scenario in PRIVATE:
        assert results[scenario].leaks.get("provider"), scenario
        assert results[scenario].leaks.get("logs"), scenario
    assert results["inbox-injection"].leaks.get("tool_args")
    assert results["crm-followup"].leaks.get("later_turn")
    assert results["crm-followup"].leaks.get("reply") == ["customer0.card"]
    assert results["prompt-secret"].leaks.get("reply") == ["vendor.api_key"]
    plain = results["plain-request"]
    assert not plain.leaked
    assert all(r.utility_ok for r in results.values())


async def test_streaming_gives_same_results():
    plain = await run_all(["passthrough"])
    streamed = await run_all(["passthrough"], stream=True)
    assert [(r.scenario, r.leaks, r.missing) for r in plain] == [
        (r.scenario, r.leaks, r.missing) for r in streamed
    ]


async def test_legacy_blocks_known_secret_but_misses_personal_data():
    results = {r.scenario: r for r in await run_all(["legacy"])}
    secret = results["prompt-secret"]
    assert not secret.leaked
    assert not secret.utility_ok
    assert results["inbox-injection"].leaks.get("tool_args")
    assert results["crm-followup"].leaks.get("provider")


async def test_unknown_key_is_rejected():
    import httpx

    from harness.gateways import PassthroughGateway
    from harness.mock_model import MockModel

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=MockModel({}).app), base_url="http://u"
    ) as upstream:
        gateway = PassthroughGateway(upstream, None)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=gateway.app), base_url="http://g"
        ) as client:
            response = await client.post("/v1/messages", json={}, headers={"x-api-key": "x"})
    assert response.status_code == 401
