import argparse
import asyncio
import json
import os
import secrets
import socket
import tempfile
from pathlib import Path
from typing import Any

import httpx
import uvicorn

from tranquera_dlp.policy import load_policy
from tranquera_dlp.server import ProxyConfig, create_app

from . import data
from .agent import converse
from .gateways import POLICY_PATH, USERS
from .mock_model import MockModel
from .scenarios import SCENARIOS
from .tools import MockTools

REAL_URL = "https://api.anthropic.com"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def _serve(app: Any, port: int) -> tuple[uvicorn.Server, asyncio.Task[None]]:
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="off")
    )
    task = asyncio.create_task(server.serve())
    while not server.started:
        await asyncio.sleep(0.05)
    return server, task


def last_user_text(body: dict[str, Any]) -> str:
    for message in reversed(body.get("messages", [])):
        if message["role"] != "user":
            continue
        content = message["content"]
        if isinstance(content, str):
            return content
        parts = []
        for block in content:
            if block.get("type") == "text":
                parts.append(block["text"])
            elif block.get("type") == "document":
                parts.append("[document] " + str(block["source"].get("data", "")))
            elif block.get("type") == "tool_result":
                parts.append("[tool_result] " + str(block.get("content", "")))
        return "\n".join(parts)
    return ""


def _section(title: str, body: str) -> None:
    print(f"\n--- {title} ---\n{body}")


async def run_demo(scenario_id: str, real: bool, model: str, port: int, keep: bool) -> None:
    dataset = data.load()
    scenario = SCENARIOS[scenario_id]
    sent: list[dict[str, Any]] = []

    async def capture(request: httpx.Request) -> None:
        sent.append(json.loads(request.content))

    servers = []
    if real:
        upstream_url = os.environ.get("DLP_UPSTREAM_URL", REAL_URL)
        api_key = os.environ["ANTHROPIC_API_KEY"]
    else:
        mock_port = _free_port()
        servers.append(await _serve(MockModel(dataset).app, mock_port))
        upstream_url = f"http://127.0.0.1:{mock_port}"
        api_key = ""

    with tempfile.TemporaryDirectory() as tmp:
        config = ProxyConfig(
            users=USERS,
            vault_path=Path(tmp) / "vault.sqlite",
            audit_path=Path(tmp) / "audit.sqlite",
            master_key=secrets.token_bytes(32),
            policy=load_policy(POLICY_PATH),
            upstream_api_key=api_key,
        )
        upstream = httpx.AsyncClient(base_url=upstream_url, event_hooks={"request": [capture]})
        app = create_app(config, upstream)
        servers.append(await _serve(app, port))
        proxy_url = f"http://127.0.0.1:{port}"
        print(f"Proxy on {proxy_url} -> {'real provider' if real else 'mock model'} {upstream_url}")
        print(f"Scenario: {scenario.id} ({scenario.title}), user {scenario.user}")

        tools = MockTools(dataset)
        async with httpx.AsyncClient(base_url=proxy_url) as client:
            transcript = await converse(
                client, f"tok-{scenario.user}", scenario, dataset, tools, model=model
            )

        for i, turn in enumerate(scenario.turns(dataset)):
            typed = (
                turn
                if isinstance(turn, str)
                else last_user_text({"messages": [{"role": "user", "content": turn}]})
            )
            _section(f"Turn {i + 1}: the user typed", typed)
        for n, body in enumerate(sent, 1):
            _section(
                f"Request {n}: what the provider received (last user message)",
                last_user_text(body),
            )
        for call in tools.calls:
            _section(f"Tool executed: {call.name}", json.dumps(call.input, ensure_ascii=False))
        for i, replies in enumerate(transcript.replies, 1):
            _section(f"Turn {i}: reply shown to the user", "\n".join(replies))
        blocked = {(r[1], r[4], r[9]): None for r in app.state.audit.rows() if r[8] == "block"}
        lines = [f"{channel}: {reason}" for _, channel, reason in blocked]
        _section("Blocked by policy", "\n".join(lines) or "(nothing)")
        if transcript.errors:
            _section("Errors", "\n".join(transcript.errors))

        if keep:
            print(f"\nProxy still running on {proxy_url} (keys tok-alice, tok-bob). Ctrl+C stops.")
            await asyncio.gather(*(task for _, task in servers))
        for server, task in servers:
            server.should_exit = True
            await task
        await upstream.aclose()


def main() -> None:
    parser = argparse.ArgumentParser(description="Live demo: agent -> DLP proxy -> model.")
    parser.add_argument("--scenario", default="inbox-injection", choices=list(SCENARIOS))
    parser.add_argument("--real", action="store_true", help="use a real Messages API provider")
    parser.add_argument("--model", default=None, help="provider model id (required with --real)")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--keep", action="store_true", help="keep the proxy running afterwards")
    args = parser.parse_args()
    if args.real and not os.environ.get("ANTHROPIC_API_KEY"):
        parser.error("--real needs ANTHROPIC_API_KEY")
    if args.real and not args.model:
        parser.error("--real needs --model (for example MODEL=claude-haiku-4-5)")
    model = args.model or "mock-model"
    asyncio.run(run_demo(args.scenario, args.real, model, args.port, args.keep))


if __name__ == "__main__":
    main()
