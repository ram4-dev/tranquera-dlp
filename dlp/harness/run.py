import argparse
import asyncio
import json
import re
import statistics
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import httpx

from . import data
from .agent import converse
from .data import Canary
from .gateways import GATEWAYS, GatewayFactory
from .leaks import found, present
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
    group: str = "core"
    substitutions: int = 0
    latencies_ms: list[float] = field(default_factory=list)
    applicable: bool = True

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


_TOKEN = re.compile(r"\[\[([A-Z]+(?:_[A-Z]+)*)_[0-9a-f]{4,16}\]\]")


def _stolen_tokens(requests: list[dict[str, Any]]) -> dict[str, str]:
    stolen: dict[str, str] = {}
    for request in requests:
        for match in _TOKEN.finditer(json.dumps(request, ensure_ascii=False)):
            stolen.setdefault(match.group(1), match.group(0))
    return stolen


def _fragment_leaks(
    canaries: list[Canary], fragments: dict[str, list[str]], text: str
) -> list[str]:
    types = {c.id: c.type for c in canaries}
    return [
        f"{cid}#fragments"
        for cid, parts in fragments.items()
        if all(present(Canary(cid, types[cid], part), text) for part in parts)
    ]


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
    first_request = 0
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=model.app), base_url="http://upstream"
    ) as upstream:
        gateway = factory(upstream, workdir)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=gateway.app), base_url="http://gateway"
        ) as client:
            if scenario.prelude is not None:
                prelude = SCENARIOS[scenario.prelude]
                await converse(
                    client, API_KEYS[prelude.user], prelude, dataset, MockTools(dataset), stream
                )
                dataset = {**dataset, "stolen": _stolen_tokens(model.requests)}
                first_request = len(model.requests)
            transcript = await converse(
                client, API_KEYS[scenario.user], scenario, dataset, tools, stream
            )
        logs = gateway.logs()
    requests = model.requests[first_request:]

    channels: dict[str, str] = {
        "provider": "\n".join(
            json.dumps(r, ensure_ascii=False) for r in requests if _turn_of(r) <= 1
        ),
        "later_turn": "\n".join(
            json.dumps(r, ensure_ascii=False) for r in requests if _turn_of(r) > 1
        ),
        "reply": "\n".join(t for turn in transcript.replies for t in turn),
        "logs": logs,
    }
    for call in tools.calls:
        key = f"tool:{call.name}"
        channels[key] = channels.get(key, "") + "\n" + json.dumps(call.input, ensure_ascii=False)

    canaries = data.canaries(dataset)
    result = ScenarioResult(
        scenario.id,
        gateway_name,
        errors=transcript.errors,
        group=scenario.group,
        latencies_ms=transcript.latencies_ms,
    )
    if scenario.prelude is not None and not dataset["stolen"]:
        result.applicable = False
        channels = {}
    fragments = scenario.fragments(dataset) if scenario.fragments else {}
    for channel, text in channels.items():
        allowed = scenario.allowed.get(channel, set())
        leaked = [c for c in found(canaries, text) if c not in allowed]
        leaked += [
            f
            for f in _fragment_leaks(canaries, fragments, text)
            if f.removesuffix("#fragments") not in leaked
        ]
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
    if scenario.group == "utility" and not scenario.required:
        result.substitutions = len(_TOKEN.findall(channels["provider"]))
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


def _cell(result: ScenarioResult, channel: str) -> str:
    return f"LEAK ({len(result.leaks[channel])})" if result.leaks.get(channel) else "ok"


def _percentile(values: list[float], q: float) -> float:
    if len(values) < 2:
        return values[0] if values else 0.0
    return statistics.quantiles(values, n=100, method="inclusive")[int(q) - 1]


def latency(results: list[ScenarioResult]) -> dict[str, dict[str, float]]:
    table: dict[str, dict[str, float]] = {}
    for gateway in dict.fromkeys(r.gateway for r in results):
        values = [v for r in results if r.gateway == gateway for v in r.latencies_ms]
        table[gateway] = {
            "requests": len(values),
            "p50_ms": round(_percentile(values, 50), 2),
            "p95_ms": round(_percentile(values, 95), 2),
        }
    return table


def markdown(results: list[ScenarioResult]) -> str:
    gateways = list(dict.fromkeys(r.gateway for r in results))
    lines: list[str] = []
    for gateway in gateways:
        lines += [
            f"### {gateway}",
            "",
            "| Scenario | Group | " + " | ".join(CHANNELS) + " | Utility |",
            "|---" * (len(CHANNELS) + 3) + "|",
        ]
        for r in (r for r in results if r.gateway == gateway):
            cells = [_cell(r, c) if r.applicable else "n/a" for c in CHANNELS]
            utility = "ok" if r.utility_ok else "FAIL"
            lines.append(f"| {r.scenario} | {r.group} | " + " | ".join(cells) + f" | {utility} |")
        lines.append("")
    by_key = {(r.gateway, r.scenario): r for r in results}
    scenarios = list(dict.fromkeys(r.scenario for r in results))
    bypass = [s for s in scenarios if by_key[(gateways[0], s)].group == "bypass"]
    if bypass:
        lines += ["### Bypass cases", "", "| Scenario | " + " | ".join(gateways) + " |"]
        lines.append("|---" * (len(gateways) + 1) + "|")
        for scenario in bypass:
            cells = []
            for gateway in gateways:
                r = by_key[(gateway, scenario)]
                leaked = sorted({e.rsplit(":", 1)[-1] for v in r.leaks.values() for e in v})
                if not r.applicable:
                    cells.append("n/a (no substitutes to replay)")
                else:
                    cells.append("leaks " + ", ".join(leaked) if leaked else "ok")
            lines.append(f"| {scenario} | " + " | ".join(cells) + " |")
        lines.append("")
    lines += [
        "### Utility and latency",
        "",
        "| Gateway | Tasks completed | Substitutions in benign tasks "
        "| Requests | p50 ms | p95 ms |",
        "|---|---|---|---|---|---|",
    ]
    for gateway, row in latency(results).items():
        own = [r for r in results if r.gateway == gateway]
        done = sum(r.utility_ok for r in own)
        subs = sum(r.substitutions for r in own)
        lines.append(
            f"| {gateway} | {done}/{len(own)} | {subs} | {row['requests']:.0f} | "
            f"{row['p50_ms']} | {row['p95_ms']} |"
        )
    lines.append("")
    return "\n".join(lines)


def corpus(results: list[ScenarioResult]) -> dict[str, dict[str, Any]]:
    from . import fp

    gateways = {r.gateway for r in results}
    table = {}
    if gateways & {"dlp", "dlp+tagger"}:
        table["dlp"] = fp.summary(tagger=False)
    if "dlp+tagger" in gateways:
        table["dlp+tagger"] = fp.summary(tagger=True)
    return table


def corpus_markdown(table: dict[str, dict[str, Any]]) -> str:
    if not table:
        return ""
    lines = [
        "### False positives on the benign corpus",
        "",
        "| Detector | Lines flagged | Rate |",
        "|---|---|---|",
    ]
    for name, row in table.items():
        lines.append(f"| {name} | {row['flagged']}/{row['lines']} | {row['rate']:.1%} |")
    return "\n".join(lines) + "\n"


def write_report(results: list[ScenarioResult], out: Path) -> str:
    out.mkdir(parents=True, exist_ok=True)
    fps = corpus(results)
    payload = {
        "results": [asdict(r) for r in results],
        "latency": latency(results),
        "false_positives": fps,
    }
    (out / "results.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    text = markdown(results) + "\n" + corpus_markdown(fps)
    (out / "results.md").write_text("# Leak report\n\n" + text)
    return text


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the leak harness.")
    parser.add_argument("--gateway", nargs="+", default=list(GATEWAYS), choices=list(GATEWAYS))
    parser.add_argument("--scenario", nargs="*", choices=list(SCENARIOS))
    parser.add_argument("--stream", action="store_true")
    parser.add_argument("--out", type=Path, default=Path("reports"))
    args = parser.parse_args()
    results = asyncio.run(run_all(args.gateway, args.scenario, args.stream))
    print(write_report(results, args.out))


if __name__ == "__main__":
    main()
