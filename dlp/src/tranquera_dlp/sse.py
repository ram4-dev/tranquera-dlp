import json
from collections.abc import Iterator
from typing import Any


def encode(message: dict[str, Any]) -> Iterator[str]:
    start = {**message, "content": [], "stop_reason": None, "stop_sequence": None}
    yield _event("message_start", {"type": "message_start", "message": start})
    for index, block in enumerate(message.get("content", [])):
        if block["type"] == "text":
            opening = {"type": "text", "text": ""}
            delta = {"type": "text_delta", "text": block["text"]}
        elif block["type"] == "tool_use":
            opening = {"type": "tool_use", "id": block["id"], "name": block["name"], "input": {}}
            delta = {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}
        else:
            opening = {"type": "thinking", "thinking": ""}
            delta = {"type": "thinking_delta", "thinking": block.get("thinking", "")}
        yield _event(
            "content_block_start",
            {"type": "content_block_start", "index": index, "content_block": opening},
        )
        yield _event(
            "content_block_delta", {"type": "content_block_delta", "index": index, "delta": delta}
        )
        if block["type"] == "thinking" and "signature" in block:
            signature = {"type": "signature_delta", "signature": block["signature"]}
            yield _event(
                "content_block_delta",
                {"type": "content_block_delta", "index": index, "delta": signature},
            )
        yield _event("content_block_stop", {"type": "content_block_stop", "index": index})
    yield _event(
        "message_delta",
        {
            "type": "message_delta",
            "delta": {
                "stop_reason": message.get("stop_reason"),
                "stop_sequence": message.get("stop_sequence"),
            },
            "usage": {"output_tokens": message.get("usage", {}).get("output_tokens", 0)},
        },
    )
    yield _event("message_stop", {"type": "message_stop"})


def _event(name: str, payload: dict[str, Any]) -> str:
    return f"event: {name}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"
