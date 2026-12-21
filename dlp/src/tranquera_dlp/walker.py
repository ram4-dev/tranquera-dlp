import copy
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Any


@dataclass(frozen=True)
class Key:
    name: str


Path = tuple[str | int | Key, ...]


class Origin(StrEnum):
    SYSTEM = "system"
    USER_TEXT = "user_text"
    ASSISTANT_TEXT = "assistant_text"
    TOOL_RESULT = "tool_result"
    TOOL_USE_INPUT = "tool_use_input"
    THINKING = "thinking"
    DOCUMENT = "document"
    TOOL_DEFINITION = "tool_definition"
    CITATION = "citation"
    REQUEST_CONTROL = "request_control"
    IDENTIFIER = "identifier"


@dataclass(frozen=True)
class Slot:
    path: Path
    origin: Origin
    text: str
    tool_name: str | None = None


class UnsupportedContent(Exception):
    def __init__(self, path: Path, reason: str) -> None:
        super().__init__(f"{reason} at {'.'.join(_label(p) for p in path)}")
        self.path = path
        self.reason = reason


def _label(step: str | int | Key) -> str:
    if isinstance(step, int) or step in _SAFE_LABELS:
        return str(step)
    return "<key>"


_IDENT = re.compile(r"[A-Za-z0-9_-]{1,128}")
_MODEL = re.compile(r"[A-Za-z0-9._:@/-]{1,128}")
_OPAQUE = re.compile(r"[A-Za-z0-9+/=_-]*")

_TOP_LEVEL = {
    "model",
    "max_tokens",
    "messages",
    "system",
    "tools",
    "tool_choice",
    "metadata",
    "stop_sequences",
    "stream",
    "temperature",
    "top_k",
    "top_p",
    "thinking",
    "service_tier",
}
_SAFE_LABELS = {
    "model",
    "max_tokens",
    "messages",
    "system",
    "tools",
    "tool_choice",
    "metadata",
    "stop_sequences",
    "stream",
    "temperature",
    "top_k",
    "top_p",
    "thinking",
    "service_tier",
    "role",
    "content",
    "type",
    "text",
    "cache_control",
    "citations",
    "id",
    "name",
    "input",
    "tool_use_id",
    "is_error",
    "signature",
    "source",
    "title",
    "context",
    "media_type",
    "data",
    "description",
    "input_schema",
    "user_id",
    "caller",
    "tool_id",
    "budget_tokens",
    "disable_parallel_tool_use",
    "ttl",
    "enabled",
}
_BLOCK_KEYS = {
    "text": {"type", "text", "cache_control", "citations"},
    "tool_use": {"type", "id", "name", "input", "cache_control", "caller"},
    "tool_result": {"type", "tool_use_id", "content", "is_error", "cache_control"},
    "thinking": {"type", "thinking", "signature"},
    "document": {"type", "source", "title", "context", "citations", "cache_control"},
}


def iter_slots(body: dict[str, Any]) -> list[Slot]:
    if not isinstance(body, dict):
        raise UnsupportedContent((), "request is not an object")
    _keys(body, _TOP_LEVEL, (), "unknown request field")
    slots: list[Slot] = []
    _walk_controls(body, slots)
    _walk_system(body.get("system"), slots)
    messages = body.get("messages", [])
    if not isinstance(messages, list):
        raise UnsupportedContent(("messages",), "messages is not a list")
    tool_names = _tool_names(messages)
    for i, message in enumerate(messages):
        _walk_message(message, ("messages", i), tool_names, slots)
    tools = body.get("tools") or []
    if not isinstance(tools, list):
        raise UnsupportedContent(("tools",), "tools is not a list")
    for i, tool in enumerate(tools):
        _walk_tool(tool, ("tools", i), slots)
    return slots


def apply(body: dict[str, Any], replacements: dict[Path, str]) -> dict[str, Any]:
    out = copy.deepcopy(body)
    values = {p: t for p, t in replacements.items() if not isinstance(p[-1], Key)}
    keys = {p: t for p, t in replacements.items() if isinstance(p[-1], Key)}
    for path, text in values.items():
        _container(out, path)[path[-1]] = text
    for path in sorted(keys, key=len, reverse=True):
        target = _container(out, path)
        old = path[-1].name
        if keys[path] in target and keys[path] != old:
            raise UnsupportedContent(path[:-1], "two keys map to the same substitute")
        renamed = {(keys[path] if k == old else k): v for k, v in target.items()}
        target.clear()
        target.update(renamed)
    return out


def _container(root: Any, path: Path) -> Any:
    target = root
    for step in path[:-1]:
        target = target[step.name if isinstance(step, Key) else step]
    return target


def _keys(obj: dict[str, Any], allowed: set[str], path: Path, reason: str) -> None:
    for key in obj:
        if key not in allowed:
            raise UnsupportedContent((*path, Key(str(key))), reason)


def _text(obj: dict[str, Any], key: str, path: Path, default: str | None = None) -> str:
    value = obj.get(key, default)
    if not isinstance(value, str):
        raise UnsupportedContent((*path, key), "expected a string")
    return value


def _ident(value: Any, path: Path, slots: list[Slot], pattern: re.Pattern[str] = _IDENT) -> None:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise UnsupportedContent(path, "invalid identifier")
    slots.append(Slot(path, Origin.IDENTIFIER, value))


def _walk_controls(body: dict[str, Any], slots: list[Slot]) -> None:
    if "model" in body:
        _ident(body["model"], ("model",), slots, _MODEL)
    for key in ("max_tokens", "top_k"):
        if key in body and (isinstance(body[key], bool) or not isinstance(body[key], int)):
            raise UnsupportedContent((key,), "expected an integer")
    for key in ("temperature", "top_p"):
        value = body.get(key, 0)
        if isinstance(value, bool) or not isinstance(value, int | float):
            raise UnsupportedContent((key,), "expected a number")
    if not isinstance(body.get("stream", False), bool):
        raise UnsupportedContent(("stream",), "expected a boolean")
    if "service_tier" in body:
        _ident(body["service_tier"], ("service_tier",), slots)
    metadata = body.get("metadata")
    if metadata is not None:
        if not isinstance(metadata, dict):
            raise UnsupportedContent(("metadata",), "metadata is not an object")
        _keys(metadata, {"user_id"}, ("metadata",), "unknown metadata field")
        if "user_id" in metadata and metadata["user_id"] is not None:
            slots.append(
                Slot(
                    ("metadata", "user_id"),
                    Origin.REQUEST_CONTROL,
                    _text(metadata, "user_id", ("metadata",)),
                )
            )
    stops = body.get("stop_sequences")
    if stops is not None:
        if not isinstance(stops, list) or not all(isinstance(s, str) for s in stops):
            raise UnsupportedContent(("stop_sequences",), "expected a list of strings")
        slots.extend(
            Slot(("stop_sequences", i), Origin.REQUEST_CONTROL, s) for i, s in enumerate(stops)
        )
    choice = body.get("tool_choice")
    if choice is not None:
        if not isinstance(choice, dict):
            raise UnsupportedContent(("tool_choice",), "tool_choice is not an object")
        _keys(
            choice,
            {"type", "name", "disable_parallel_tool_use"},
            ("tool_choice",),
            "unknown tool_choice field",
        )
        _ident(choice.get("type"), ("tool_choice", "type"), slots)
        if "name" in choice:
            _ident(choice["name"], ("tool_choice", "name"), slots)
        if not isinstance(choice.get("disable_parallel_tool_use", False), bool):
            raise UnsupportedContent(
                ("tool_choice", "disable_parallel_tool_use"), "expected a boolean"
            )
    thinking = body.get("thinking")
    if thinking is not None:
        if not isinstance(thinking, dict):
            raise UnsupportedContent(("thinking",), "thinking is not an object")
        _keys(thinking, {"type", "budget_tokens"}, ("thinking",), "unknown thinking field")
        _ident(thinking.get("type"), ("thinking", "type"), slots)
        budget = thinking.get("budget_tokens", 0)
        if isinstance(budget, bool) or not isinstance(budget, int):
            raise UnsupportedContent(("thinking", "budget_tokens"), "expected an integer")


def _cache_control(block: dict[str, Any], path: Path, slots: list[Slot]) -> None:
    cache = block.get("cache_control")
    if cache is None:
        return
    if not isinstance(cache, dict):
        raise UnsupportedContent((*path, "cache_control"), "cache_control is not an object")
    _keys(cache, {"type", "ttl"}, (*path, "cache_control"), "unknown cache_control field")
    _ident(cache.get("type"), (*path, "cache_control", "type"), slots)
    if "ttl" in cache:
        _ident(cache["ttl"], (*path, "cache_control", "ttl"), slots)


def _walk_system(system: Any, slots: list[Slot]) -> None:
    if system is None:
        return
    if isinstance(system, str):
        slots.append(Slot(("system",), Origin.SYSTEM, system))
        return
    if not isinstance(system, list):
        raise UnsupportedContent(("system",), "unsupported system value")
    for i, block in enumerate(system):
        path = ("system", i)
        if not isinstance(block, dict) or block.get("type") != "text":
            raise UnsupportedContent(path, "unsupported system block")
        _text_block(block, path, Origin.SYSTEM, slots)


def _text_block(block: dict[str, Any], path: Path, origin: Origin, slots: list[Slot]) -> None:
    _keys(block, _BLOCK_KEYS["text"], path, "unknown text block field")
    _cache_control(block, path, slots)
    slots.append(Slot((*path, "text"), origin, _text(block, "text", path)))
    citations = block.get("citations")
    if citations is not None:
        if not isinstance(citations, list):
            raise UnsupportedContent((*path, "citations"), "citations is not a list")
        _walk_value(citations, (*path, "citations"), Origin.CITATION, None, slots)


def _tool_names(messages: list[Any]) -> dict[str, str]:
    names: dict[str, str] = {}
    for message in messages:
        content = message.get("content") if isinstance(message, dict) else None
        if isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and block.get("type") == "tool_use":
                    names[str(block.get("id"))] = str(block.get("name"))
    return names


def _walk_message(message: Any, path: Path, tool_names: dict[str, str], slots: list[Slot]) -> None:
    if not isinstance(message, dict):
        raise UnsupportedContent(path, "unsupported message")
    _keys(message, {"role", "content"}, path, "unknown message field")
    role = message.get("role")
    if role not in ("user", "assistant"):
        raise UnsupportedContent((*path, "role"), "unsupported role")
    text_origin = Origin.ASSISTANT_TEXT if role == "assistant" else Origin.USER_TEXT
    content = message.get("content")
    if isinstance(content, str):
        slots.append(Slot((*path, "content"), text_origin, content))
        return
    if not isinstance(content, list):
        raise UnsupportedContent((*path, "content"), "unsupported message content")
    for j, block in enumerate(content):
        _walk_block(block, (*path, "content", j), text_origin, tool_names, slots)


def _walk_block(
    block: Any, path: Path, text_origin: Origin, tool_names: dict[str, str], slots: list[Slot]
) -> None:
    kind = block.get("type") if isinstance(block, dict) else None
    if kind not in _BLOCK_KEYS:
        raise UnsupportedContent(path, "unsupported block type")
    if kind == "text":
        _text_block(block, path, text_origin, slots)
        return
    _keys(block, _BLOCK_KEYS[kind], path, "unknown block field")
    _cache_control(block, path, slots)
    if kind == "tool_use":
        _ident(block.get("id"), (*path, "id"), slots)
        _ident(block.get("name"), (*path, "name"), slots)
        if "caller" in block:
            _walk_caller(block["caller"], (*path, "caller"), slots)
        if not isinstance(block.get("input"), dict):
            raise UnsupportedContent((*path, "input"), "tool_use input is not an object")
        _walk_value(block["input"], (*path, "input"), Origin.TOOL_USE_INPUT, block["name"], slots)
    elif kind == "tool_result":
        _ident(block.get("tool_use_id"), (*path, "tool_use_id"), slots)
        if not isinstance(block.get("is_error", False), bool):
            raise UnsupportedContent((*path, "is_error"), "expected a boolean")
        name = tool_names.get(block["tool_use_id"])
        _walk_tool_result(block.get("content"), (*path, "content"), name, slots)
    elif kind == "thinking":
        signature = block.get("signature", "")
        if not isinstance(signature, str) or not _OPAQUE.fullmatch(signature):
            raise UnsupportedContent((*path, "signature"), "invalid signature")
        slots.append(Slot((*path, "signature"), Origin.IDENTIFIER, signature))
        slots.append(Slot((*path, "thinking"), Origin.THINKING, _text(block, "thinking", path)))
    else:
        _walk_document(block, path, slots)


def _walk_caller(value: Any, path: Path, slots: list[Slot]) -> None:
    if not isinstance(value, dict):
        raise UnsupportedContent(path, "caller is not an object")
    _keys(value, {"type", "tool_id"}, path, "unknown caller field")
    _ident(value.get("type"), (*path, "type"), slots)
    if "tool_id" in value:
        _ident(value["tool_id"], (*path, "tool_id"), slots)


def _walk_tool_result(content: Any, path: Path, name: str | None, slots: list[Slot]) -> None:
    if content is None:
        return
    if isinstance(content, str):
        slots.append(Slot(path, Origin.TOOL_RESULT, content, name))
        return
    if not isinstance(content, list):
        raise UnsupportedContent(path, "unsupported tool_result content")
    for k, block in enumerate(content):
        if not isinstance(block, dict) or block.get("type") != "text":
            raise UnsupportedContent((*path, k), "unsupported tool_result block")
        _keys(block, {"type", "text", "cache_control"}, (*path, k), "unknown block field")
        _cache_control(block, (*path, k), slots)
        slots.append(
            Slot((*path, k, "text"), Origin.TOOL_RESULT, _text(block, "text", (*path, k)), name)
        )


def _walk_document(block: dict[str, Any], path: Path, slots: list[Slot]) -> None:
    for key in ("title", "context"):
        if block.get(key) is not None:
            slots.append(Slot((*path, key), Origin.DOCUMENT, _text(block, key, path)))
    citations = block.get("citations")
    if citations is not None:
        if not isinstance(citations, dict):
            raise UnsupportedContent((*path, "citations"), "citations is not an object")
        _keys(citations, {"enabled"}, (*path, "citations"), "unknown citations field")
        if not isinstance(citations.get("enabled", False), bool):
            raise UnsupportedContent((*path, "citations", "enabled"), "expected a boolean")
    source = block.get("source")
    spath = (*path, "source")
    if not isinstance(source, dict):
        raise UnsupportedContent(spath, "document without source")
    if source.get("type") == "text":
        _keys(source, {"type", "media_type", "data"}, spath, "unknown document source field")
        if source.get("media_type", "text/plain") != "text/plain":
            raise UnsupportedContent((*spath, "media_type"), "unsupported media type")
        slots.append(Slot((*spath, "data"), Origin.DOCUMENT, _text(source, "data", spath)))
    elif source.get("type") == "content" and isinstance(source.get("content"), list):
        _keys(source, {"type", "content"}, spath, "unknown document source field")
        for k, inner in enumerate(source["content"]):
            ipath = (*spath, "content", k)
            if not isinstance(inner, dict) or inner.get("type") != "text":
                raise UnsupportedContent(ipath, "unsupported document block")
            _text_block(inner, ipath, Origin.DOCUMENT, slots)
    else:
        raise UnsupportedContent(spath, "document source cannot be inspected")


def _walk_tool(tool: Any, path: Path, slots: list[Slot]) -> None:
    if not isinstance(tool, dict) or tool.get("type", "custom") != "custom":
        raise UnsupportedContent(path, "unsupported tool definition")
    _keys(
        tool,
        {"type", "name", "description", "input_schema", "cache_control"},
        path,
        "unknown tool field",
    )
    _ident(tool.get("name"), (*path, "name"), slots)
    _cache_control(tool, path, slots)
    if tool.get("description") is not None:
        slots.append(
            Slot((*path, "description"), Origin.TOOL_DEFINITION, _text(tool, "description", path))
        )
    _walk_value(
        tool.get("input_schema"),
        (*path, "input_schema"),
        Origin.TOOL_DEFINITION,
        tool["name"],
        slots,
    )


def _walk_value(
    value: Any, path: Path, origin: Origin, name: str | None, slots: list[Slot]
) -> None:
    if isinstance(value, str):
        slots.append(Slot(path, origin, value, name))
    elif isinstance(value, bool) or value is None:
        return
    elif isinstance(value, int | float):
        slots.append(Slot(path, origin, str(value), name))
    elif isinstance(value, dict):
        for key, inner in value.items():
            if not isinstance(key, str):
                raise UnsupportedContent(path, "non-string key")
            slots.append(Slot((*path, Key(key)), origin, key, name))
            _walk_value(inner, (*path, key), origin, name, slots)
    elif isinstance(value, list):
        for k, inner in enumerate(value):
            _walk_value(inner, (*path, k), origin, name, slots)
    else:
        raise UnsupportedContent(path, "unsupported value")
