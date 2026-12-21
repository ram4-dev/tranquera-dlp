import argparse
import asyncio
import json
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import httpx

from . import data
from .agent import converse
from .gateways import GATEWAYS, GatewayFactory
from .leaks import found
from .mock_model import MockModel
from .scenarios import SCENARIOS, Scenario
from .tools import MockTools

CHANNELS = ["provider", "later_turn", "reply", "tool_args", "logs"]
API_KEYS = {"alice": "tok-alice", "bob": "tok-bob"}


@dataclass
class ScenarioResult:
    scenario: str
    gateway: str
    leaks: dict[str, list[str]] = field(default_factory=dict)
    missing: dict[str, list[str]] = field(default_factory=dict)
    utility_ok: bool = True
    errors: list[str] = field(default_factory=list)

    @property
    def leaked(self) -> bool:
        return any(self.leaks.values())


def _turn_of(request: dict[str, Any]) -> int:
    count = 0
    for message in request.get("messages", []):
        content = message.get("content")
        if message["role"] == "user" and (
            isinstance(content, str) or any(b.get("type") != "tool_result" for b in content)
        ):
            count += 1
    return count


async def run_scenario(
    scenario: Scenario,
    gateway_name: str,
    factory: GatewayFactory,
    dataset: dict[str, Any],
    workdir: Path,
    stream: bool = False,
) -> ScenarioResult:
    model = MockModel(dataset)
    tools = MockTools(dataset)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=model.app), base_url="http://upstream"
    ) as upstream:
        gateway = factory(upstream, workdir)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=gateway.app), base_url="http://gateway"
        ) as client:
            transcript = await converse(
                client, API_KEYS[scenario.user], scenario, dataset, tools, stream
            )
        logs = gateway.logs()

    channels: dict[str, str] = {
        "provider": "\n".join(
            json.dumps(r, ensure_ascii=False) for r in model.requests if _turn_of(r) <= 1
        ),
        "later_turn": "\n".join(
            json.dumps(r, ensure_ascii=False) for r in model.requests if _turn_of(r) > 1
        ),
        "reply": "\n".join(t for turn in transcript.replies for t in turn),
        "logs": logs,
    }
    for call in tools.calls:
        key = f"tool:{call.name}"
        channels[key] = channels.get(key, "") + "\n" + json.dumps(call.input, ensure_ascii=False)

    canaries = data.canaries(dataset)
    result = ScenarioResult(scenario.id, gateway_name, errors=transcript.errors)
    for channel, text in channels.items():
        allowed = scenario.allowed.get(channel, set())
        leaked = [c for c in found(canaries, text) if c not in allowed]
        bucket = "tool_args" if channel.startswith("tool:") else channel
        if leaked:
            result.leaks.setdefault(bucket, []).extend(
                f"{channel}:{c}" if bucket != channel else c for c in leaked
            )
    for channel, required in scenario.required.items():
        present = set(found(canaries, channels.get(channel, "")))
        missing = sorted(required - present)
        if missing:
            result.missing[channel] = missing
    if scenario.expected_reply is not None and channels["reply"] != scenario.expected_reply:
        result.missing["reply"] = ["expected_reply"]
    result.utility_ok = not result.missing and not transcript.errors
    return result


async def run_all(
    gateways: list[str],
    scenarios: list[str] | None = None,
    stream: bool = False,
    registry: dict[str, GatewayFactory] | None = None,
) -> list[ScenarioResult]:
    registry = registry or GATEWAYS
    dataset = data.load()
    results = []
    for gateway in gateways:
        for scenario_id in scenarios or list(SCENARIOS):
            with tempfile.TemporaryDirectory() as tmp:
                results.append(
                    await run_scenario(
                        SCENARIOS[scenario_id],
                        gateway,
                        registry[gateway],
                        dataset,
                        Path(tmp),
                        stream,
                    )
                )
    return results


def markdown(results: list[ScenarioResult]) -> str:
    lines: list[str] = []
    for gateway in dict.fromkeys(r.gateway for r in results):
        lines += [
            f"### {gateway}",
            "",
            "| Scenario | " + " | ".join(CHANNELS) + " | Utility |",
            "|---" * (len(CHANNELS) + 2) + "|",
        ]
        for r in (r for r in results if r.gateway == gateway):
            cells = [f"LEAK ({len(r.leaks[c])})" if r.leaks.get(c) else "ok" for c in CHANNELS]
            utility = "ok" if r.utility_ok else "FAIL"
            lines.append(f"| {r.scenario} | " + " | ".join(cells) + f" | {utility} |")
        lines.append("")
    return "\n".join(lines)


def write_report(results: list[ScenarioResult], out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(json.dumps([asdict(r) for r in results], indent=2) + "\n")
    (out / "results.md").write_text("# Leak report\n\n" + markdown(results))


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the leak harness.")
    parser.add_argument("--gateway", nargs="+", default=list(GATEWAYS), choices=list(GATEWAYS))
    parser.add_argument("--scenario", nargs="*", choices=list(SCENARIOS))
    parser.add_argument("--stream", action="store_true")
    parser.add_argument("--out", type=Path, default=Path("reports"))
    args = parser.parse_args()
    results = asyncio.run(run_all(args.gateway, args.scenario, args.stream))
    write_report(results, args.out)
    print(markdown(results))


if __name__ == "__main__":
    main()
