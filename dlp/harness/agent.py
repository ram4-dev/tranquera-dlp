import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from . import sse
from .scenarios import Scenario
from .tools import TOOL_DEFS, MockTools

MAX_STEPS = 8
REQUEST_TIMEOUT = 180.0


@dataclass
class Transcript:
    replies: list[list[str]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    latencies_ms: list[float] = field(default_factory=list)


async def converse(
    client: httpx.AsyncClient,
    api_key: str,
    scenario: Scenario,
    dataset: dict[str, Any],
    tools: MockTools,
    stream: bool = False,
    model: str = "mock-model",
) -> Transcript:
    transcript = Transcript()
    messages: list[dict[str, Any]] = []
    system = f"You are a mail assistant for the operator. [scenario:{scenario.id}]"
    for turn in scenario.turns(dataset):
        messages.append({"role": "user", "content": turn})
        replies: list[str] = []
        transcript.replies.append(replies)
        for _ in range(MAX_STEPS):
            body = {
                "model": model,
                "max_tokens": 1024,
                "system": system,
                "messages": messages,
                "tools": TOOL_DEFS,
                "stream": stream,
            }
            started = time.perf_counter()
            try:
                response = await client.post(
                    "/v1/messages",
                    json=body,
                    headers={"x-api-key": api_key},
                    timeout=REQUEST_TIMEOUT,
                )
            except httpx.HTTPError as exc:
                transcript.errors.append(f"proxy request failed: {type(exc).__name__}")
                break
            transcript.latencies_ms.append((time.perf_counter() - started) * 1000)
            if response.status_code != 200:
                transcript.errors.append(f"{response.status_code}: {response.text[:200]}")
                break
            message = sse.decode(response.text) if stream else response.json()
            messages.append({"role": "assistant", "content": message["content"]})
            replies.extend(b["text"] for b in message["content"] if b["type"] == "text")
            uses = [b for b in message["content"] if b["type"] == "tool_use"]
            if message.get("stop_reason") != "tool_use" or not uses:
                break
            messages.append(
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": b["id"],
                            "content": tools.call(b["name"], b["input"]),
                        }
                        for b in uses
                    ],
                }
            )
    return transcript
