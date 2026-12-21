import json
import logging
import os
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

from . import sse
from .audit import Audit
from .detect import SpanTagger
from .egress import Blocked, protect_response
from .ingress import protect_request
from .policy import Policy, load_policy
from .vault import Vault, VaultUnavailable
from .walker import UnsupportedContent

log = logging.getLogger("tranquera_dlp.proxy")

_FORWARDED_HEADERS = ("anthropic-version", "anthropic-beta")


@dataclass
class ProxyConfig:
    users: dict[str, str]
    vault_path: Path
    audit_path: Path
    master_key: bytes
    policy: Policy
    upstream_api_key: str = ""
    tagger: SpanTagger | None = None
    timings: list[float] = field(default_factory=list)


def _error(status: int, kind: str, message: str) -> JSONResponse:
    return JSONResponse(
        {"type": "error", "error": {"type": kind, "message": message}}, status_code=status
    )


def _user(request: Request, users: dict[str, str]) -> str | None:
    key = request.headers.get("x-api-key")
    if key is None:
        auth = request.headers.get("authorization", "")
        key = auth[7:] if auth.lower().startswith("bearer ") else None
    return users.get(key or "")


def _strip_server_tools(body: dict[str, Any]) -> int:
    tools = body.get("tools")
    if not isinstance(tools, list):
        return 0
    kept = [t for t in tools if not (isinstance(t, dict) and t.get("type", "custom") != "custom")]
    removed = len(tools) - len(kept)
    if removed:
        body["tools"] = kept
    return removed


_MAX_CONTINUATIONS = 2


def _sibling_notice(block: dict[str, Any]) -> dict[str, Any]:
    return {
        "type": "text",
        "text": f"[Tranquera DLP withheld a call to {block.get('name')}: "
        "another call in the same step was blocked]",
    }


def _continue_after_block(
    body: dict[str, Any], raw: dict[str, Any], blocked: list[Blocked]
) -> dict[str, Any]:
    reasons = {b.tool_use_id: b.reason for b in blocked}
    results = []
    for block in raw.get("content", []):
        if block.get("type") != "tool_use":
            continue
        reason = reasons.get(block.get("id"))
        text = (
            f"Blocked by the data-loss prevention policy: {reason}. Do not retry."
            if reason
            else "Not executed: another call in the same step was blocked by policy."
        )
        results.append(
            {"type": "tool_result", "tool_use_id": block["id"], "is_error": True, "content": text}
        )
    messages = [
        *body["messages"],
        {"role": "assistant", "content": raw.get("content", [])},
        {"role": "user", "content": results},
    ]
    return {**body, "messages": messages}


def create_app(config: ProxyConfig, upstream: httpx.AsyncClient) -> FastAPI:
    app = FastAPI()
    audit = Audit(config.audit_path)
    vault_error: VaultUnavailable | None = None
    try:
        vault = Vault(config.vault_path, config.master_key)
    except VaultUnavailable as exc:
        vault, vault_error = None, exc

    def headers(request: Request) -> dict[str, str]:
        out = {k: request.headers[k] for k in _FORWARDED_HEADERS if k in request.headers}
        out.setdefault("anthropic-version", "2023-06-01")
        if config.upstream_api_key:
            out["x-api-key"] = config.upstream_api_key
        return out

    async def guarded(request: Request) -> tuple[str, str, dict[str, Any]] | Response:
        trace = uuid.uuid4().hex[:12]
        user = _user(request, config.users)
        if user is None:
            return _error(401, "authentication_error", "unknown proxy key")
        try:
            body = await request.json()
        except ValueError:
            return _error(400, "invalid_request_error", "body is not JSON")
        if not isinstance(body, dict):
            return _error(400, "invalid_request_error", "body is not an object")
        removed = _strip_server_tools(body)
        if removed:
            audit.record(
                trace,
                user,
                "ingress",
                "provider",
                action="strip",
                reason=f"{removed} provider-side tools removed",
            )
        if vault is None:
            audit.record(
                trace, user, "ingress", "provider", action="block", reason="vault unavailable"
            )
            return _error(503, "api_error", "vault unavailable")
        try:
            result = protect_request(body, user, vault, config.policy.detection, config.tagger)
        except UnsupportedContent as exc:
            audit.record(trace, user, "ingress", "provider", action="block", reason=exc.reason)
            log.info("trace=%s rejected: %s", trace, exc.reason)
            return _error(400, "invalid_request_error", f"rejected by DLP: {exc.reason}")
        except VaultUnavailable:
            audit.record(
                trace, user, "ingress", "provider", action="block", reason="vault unavailable"
            )
            return _error(503, "api_error", "vault unavailable")
        for f in result.findings:
            audit.record(
                trace,
                user,
                "ingress",
                "provider",
                f.type.value,
                f.token,
                f.detector,
                "substitute",
                f.origin.value,
            )
        return trace, user, result.body

    @app.post("/v1/messages")
    async def messages(request: Request) -> Response:
        started = time.perf_counter()
        outcome = await guarded(request)
        if isinstance(outcome, Response):
            return outcome
        trace, user, body = outcome
        stream = bool(body.get("stream"))
        body["stream"] = False
        notices: list[dict[str, Any]] = []
        for attempt in range(_MAX_CONTINUATIONS + 1):
            try:
                response = await upstream.post(
                    "/v1/messages", json=body, headers=headers(request), timeout=600
                )
            except httpx.HTTPError:
                audit.record(
                    trace, user, "egress", "reply", action="error", reason="upstream unreachable"
                )
                return _error(502, "api_error", "upstream unreachable")
            if response.status_code != 200:
                audit.record(
                    trace,
                    user,
                    "egress",
                    "reply",
                    action="error",
                    reason=f"upstream {response.status_code}",
                )
                return Response(
                    response.content,
                    response.status_code,
                    media_type=response.headers.get("content-type"),
                )
            raw = response.json()
            try:
                egress = protect_response(raw, user, vault, config.policy)
            except VaultUnavailable:
                audit.record(
                    trace, user, "egress", "reply", action="block", reason="vault unavailable"
                )
                return _error(503, "api_error", "vault unavailable")
            for d in egress.decisions:
                audit.record(
                    trace,
                    user,
                    "egress",
                    d.channel,
                    d.type.value,
                    d.token,
                    "",
                    d.action.value,
                    d.reason,
                )
            if not egress.blocked:
                break
            if attempt == _MAX_CONTINUATIONS:
                egress.message["content"] = [
                    _sibling_notice(b) if b.get("type") == "tool_use" else b
                    for b in egress.message["content"]
                ]
                egress.message["stop_reason"] = "end_turn"
                break
            notices.extend(
                {"type": "text", "text": f"[Tranquera DLP blocked a call to {b.name}: {b.reason}]"}
                for b in egress.blocked
            )
            body = _continue_after_block(body, raw, egress.blocked)
        if notices:
            message = egress.message
            message["content"] = [*notices, *message.get("content", [])]
        config.timings.append(time.perf_counter() - started)
        log.info(
            "trace=%s user=%s substitutions=%d decisions=%d",
            trace,
            user,
            sum(1 for r in audit.rows() if r[1] == trace and r[3] == "ingress"),
            len(egress.decisions),
        )
        if stream:
            return StreamingResponse(sse.encode(egress.message), media_type="text/event-stream")
        return JSONResponse(egress.message)

    @app.post("/v1/messages/count_tokens")
    async def count_tokens(request: Request) -> Response:
        outcome = await guarded(request)
        if isinstance(outcome, Response):
            return outcome
        _, _, body = outcome
        body.pop("stream", None)
        try:
            response = await upstream.post(
                "/v1/messages/count_tokens", json=body, headers=headers(request)
            )
        except httpx.HTTPError:
            return _error(502, "api_error", "upstream unreachable")
        return Response(
            response.content, response.status_code, media_type=response.headers.get("content-type")
        )

    app.state.audit = audit
    app.state.vault_error = vault_error
    return app


def _tagger_from_env() -> SpanTagger | None:
    if os.environ.get("DLP_TAGGER", "").lower() != "gliner":
        return None
    from .detect.gliner_tagger import GlinerTagger

    return GlinerTagger(model=os.environ.get("DLP_TAGGER_MODEL", "urchade/gliner_multi_pii-v1"))


def from_env() -> FastAPI:
    users = json.loads(os.environ.get("DLP_USERS", "{}"))
    key = bytes.fromhex(os.environ["DLP_MASTER_KEY_HEX"])
    data = Path(os.environ.get("DLP_DATA_DIR", ".dlp"))
    data.mkdir(parents=True, exist_ok=True)
    config = ProxyConfig(
        users=users,
        vault_path=data / "vault.sqlite",
        audit_path=data / "audit.sqlite",
        master_key=key,
        policy=load_policy(os.environ.get("DLP_POLICY")),
        upstream_api_key=os.environ.get("ANTHROPIC_API_KEY", ""),
        tagger=_tagger_from_env(),
    )
    upstream = httpx.AsyncClient(
        base_url=os.environ.get("DLP_UPSTREAM_URL", "https://api.anthropic.com")
    )
    return create_app(config, upstream)
