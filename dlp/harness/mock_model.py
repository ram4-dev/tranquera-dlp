import json
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse

from . import conversation as conv
from . import sse
from .scenarios import SCENARIO_TAG, SCENARIOS


class MockModel:
    def __init__(self, dataset: dict[str, Any]) -> None:
        self.dataset = dataset
        self.requests: list[dict[str, Any]] = []
        self.app = FastAPI()
        self.app.post("/v1/messages")(self._messages)

    async def _messages(self, request: Request) -> Any:
        body = await request.json()
        self.requests.append(json.loads(json.dumps(body)))
        system = "\n".join(conv.strings(body.get("system", "")))
        match = SCENARIO_TAG.search(system)
        if match is None or match.group(1) not in SCENARIOS:
            return JSONResponse(
                {
                    "type": "error",
                    "error": {"type": "invalid_request_error", "message": "unknown scenario"},
                },
                status_code=400,
            )
        content, stop = SCENARIOS[match.group(1)].script(body, self.dataset)
        message = {
            "id": f"msg_mock_{len(self.requests)}",
            "type": "message",
            "role": "assistant",
            "model": body.get("model", "mock"),
            "content": content,
            "stop_reason": stop,
            "stop_sequence": None,
            "usage": {"input_tokens": 1, "output_tokens": 1},
        }
        if body.get("stream"):
            return StreamingResponse(sse.encode(message), media_type="text/event-stream")
        return JSONResponse(message)
