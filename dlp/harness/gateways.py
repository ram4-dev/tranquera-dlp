import json
import logging
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

from . import sse

USERS = {"tok-alice": "alice", "tok-bob": "bob"}


class Gateway(Protocol):
    app: FastAPI

    def logs(self) -> str: ...


GatewayFactory = Callable[[httpx.AsyncClient, Path], Gateway]


class _Capture(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(self.format(record))


def _logger(name: str) -> tuple[logging.Logger, _Capture]:
    logger = logging.getLogger(f"harness.gateway.{name}.{id(object())}")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    capture = _Capture()
    logger.addHandler(capture)
    return logger, capture


def _unauthorized() -> JSONResponse:
    return JSONResponse(
        {"type": "error", "error": {"type": "authentication_error", "message": "unknown key"}},
        status_code=401,
    )


async def _forward(upstream: httpx.AsyncClient, body: dict[str, Any]) -> httpx.Response:
    return await upstream.post("/v1/messages", json=body, timeout=30)


class PassthroughGateway:
    def __init__(self, upstream: httpx.AsyncClient, workdir: Path) -> None:
        self._upstream = upstream
        self._log, self._capture = _logger("passthrough")
        self.app = FastAPI()
        self.app.post("/v1/messages")(self._messages)

    async def _messages(self, request: Request) -> Response:
        user = USERS.get(request.headers.get("x-api-key", ""))
        if user is None:
            return _unauthorized()
        body = await request.json()
        self._log.info("request user=%s body=%s", user, json.dumps(body, ensure_ascii=False))
        response = await _forward(self._upstream, body)
        self._log.info("response user=%s body=%s", user, response.text)
        return Response(
            response.content, response.status_code, media_type=response.headers.get("content-type")
        )

    def logs(self) -> str:
        return "\n".join(self._capture.lines)


LEGACY_POLICIES = [
    ("aws-access-key", r"AKIA[0-9A-Z]{16}"),
    ("github-token", r"gh[pousr]_[A-Za-z0-9]{36,}"),
    ("pem-private-key", r"-----BEGIN (RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----"),
    ("anthropic-api-key", r"sk-ant-[A-Za-z0-9_\-]{20,}"),
    ("generic-api-key", r"sk-[A-Za-z0-9][A-Za-z0-9_#\-]{12,}"),
]


def _legacy_texts(body: dict[str, Any]) -> list[str]:
    texts: list[str] = []
    system = body.get("system")
    if isinstance(system, str):
        texts.append(system)
    elif isinstance(system, list):
        texts.extend(b.get("text", "") for b in system if b.get("type") == "text")
    for message in body.get("messages", []):
        content = message.get("content")
        if isinstance(content, str):
            texts.append(content)
        elif isinstance(content, list):
            texts.extend(b.get("text", "") for b in content if b.get("type") == "text")
    return texts


class LegacyTranqueraGateway:
    def __init__(self, upstream: httpx.AsyncClient, workdir: Path) -> None:
        self._upstream = upstream
        self._log, self._capture = _logger("legacy")
        self._policies = [(slug, re.compile(p)) for slug, p in LEGACY_POLICIES]
        self.app = FastAPI()
        self.app.post("/v1/messages")(self._messages)

    async def _messages(self, request: Request) -> Response:
        user = USERS.get(request.headers.get("x-api-key", ""))
        if user is None:
            return _unauthorized()
        body = await request.json()
        texts = _legacy_texts(body)
        hits = [
            (slug, m.group(0)) for slug, rx in self._policies for t in texts for m in rx.finditer(t)
        ]
        stored = "\n".join(texts)
        for slug, matched in hits:
            stored = stored.replace(matched, f"[REDACTED:{slug}]")
        self._log.info("interaction user=%s prompt=%s", user, stored)
        if hits:
            return _block_response(body, hits[0][0])
        response = await _forward(self._upstream, body)
        return Response(
            response.content, response.status_code, media_type=response.headers.get("content-type")
        )

    def logs(self) -> str:
        return "\n".join(self._capture.lines)


def _block_response(body: dict[str, Any], slug: str) -> Response:
    message = {
        "id": "msg_blocked",
        "type": "message",
        "role": "assistant",
        "model": body.get("model", ""),
        "content": [{"type": "text", "text": f"Blocked by organization policy: {slug}."}],
        "stop_reason": "end_turn",
        "stop_sequence": None,
        "usage": {"input_tokens": 0, "output_tokens": 0},
    }
    if body.get("stream"):
        return Response("".join(sse.encode(message)), media_type="text/event-stream")
    return JSONResponse(message)


POLICY_PATH = Path(__file__).parent.parent / "policy" / "demo.yaml"
DEMO_MASTER_KEY = bytes(range(32))


_TAGGER: list[Any] = []


def shared_tagger() -> Any:
    if not _TAGGER:
        from tranquera_dlp.detect.gliner_tagger import GlinerTagger

        _TAGGER.append(GlinerTagger())
    return _TAGGER[0]


def tagger_available() -> bool:
    import importlib.util

    return importlib.util.find_spec("gliner") is not None


class DlpGateway:
    tagger: bool = False

    def __init__(self, upstream: httpx.AsyncClient, workdir: Path) -> None:
        from tranquera_dlp.policy import load_policy
        from tranquera_dlp.server import ProxyConfig, create_app

        self._log, self._capture = _logger("dlp")
        proxy_logger = logging.getLogger("tranquera_dlp")
        proxy_logger.setLevel(logging.INFO)
        proxy_logger.addHandler(self._capture)
        self._proxy_logger = proxy_logger
        self.config = ProxyConfig(
            users=USERS,
            vault_path=workdir / "vault.sqlite",
            audit_path=workdir / "audit.sqlite",
            master_key=DEMO_MASTER_KEY,
            policy=load_policy(POLICY_PATH),
            tagger=shared_tagger() if self.tagger else None,
        )
        self.app = create_app(self.config, upstream)

    def logs(self) -> str:
        self._proxy_logger.removeHandler(self._capture)
        rows = "\n".join(json.dumps(r, ensure_ascii=False) for r in self.app.state.audit.rows())
        return "\n".join(self._capture.lines) + "\n" + rows


class DlpTaggerGateway(DlpGateway):
    tagger = True


GATEWAYS: dict[str, GatewayFactory] = {
    "passthrough": PassthroughGateway,
    "legacy": LegacyTranqueraGateway,
    "dlp": DlpGateway,
}
if tagger_available():
    GATEWAYS["dlp+tagger"] = DlpTaggerGateway
