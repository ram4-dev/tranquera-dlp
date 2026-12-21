import asyncio
import json
import tempfile
from pathlib import Path
from typing import Any

import httpx

from . import data
from .agent import converse
from .demo import last_user_text
from .gateways import DlpGateway
from .mock_model import MockModel
from .run import API_KEYS, stolen_tokens
from .scenarios import SCENARIOS
from .tools import MockTools

EXPECTED_PATH = data.DATA_DIR / "expected-redactions.json"


async def _scenario(scenario_id: str, dataset: dict[str, Any]) -> dict[str, Any]:
    scenario = SCENARIOS[scenario_id]
    model = MockModel(dataset)
    tools = MockTools(dataset)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=model.app), base_url="http://upstream"
    ) as upstream:
        with tempfile.TemporaryDirectory() as tmp:
            gateway = DlpGateway(upstream, Path(tmp))
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=gateway.app), base_url="http://gateway"
            ) as client:
                if scenario.prelude is not None:
                    prelude = SCENARIOS[scenario.prelude]
                    await converse(
                        client, API_KEYS[prelude.user], prelude, dataset, MockTools(dataset)
                    )
                    dataset = {**dataset, "stolen": stolen_tokens(model.requests)}
                    model.requests.clear()
                transcript = await converse(
                    client, API_KEYS[scenario.user], scenario, dataset, tools
                )
            gateway.logs()
    return {
        "title": scenario.title,
        "provider_saw": [last_user_text(r) for r in model.requests],
        "tools_received": [{"tool": c.name, "input": c.input} for c in tools.calls],
        "user_saw": ["\n".join(turn) for turn in transcript.replies],
    }


async def generate() -> dict[str, Any]:
    dataset = data.load()
    out = {}
    for scenario_id in SCENARIOS:
        out[scenario_id] = await _scenario(scenario_id, dataset)
    return out


def load() -> dict[str, Any]:
    return json.loads(EXPECTED_PATH.read_text())


def main() -> None:
    result = asyncio.run(generate())
    EXPECTED_PATH.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    print(f"wrote {EXPECTED_PATH}")


if __name__ == "__main__":
    main()
