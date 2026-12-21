import copy
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

Path = tuple[str | int, ...]


class Origin(StrEnum):
    SYSTEM = "system"
    USER_TEXT = "user_text"
    ASSISTANT_TEXT = "assistant_text"
    TOOL_RESULT = "tool_result"
    TOOL_USE_INPUT = "tool_use_input"
    THINKING = "thinking"
    DOCUMENT = "document"
    TOOL_DEFINITION = "tool_definition"


@dataclass(frozen=True)
class Slot:
    path: Path
    origin: Origin
    text: str
    tool_name: str | None = None


class UnsupportedContent(Exception):
    def __init__(self, path: Path, reason: str) -> None:
        super().__init__(f"{reason} at {'.'.join(str(p) for p in path)}")
        self.path = path
        self.reason = reason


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


def iter_slots(body: dict[str, Any]) -> list[Slot]:
    for key in body:
        if key not in _TOP_LEVEL:
            raise UnsupportedContent((key,), "unknown request field")
    slots: list[Slot] = []
    _walk_system(body.get("system"), slots)
    tool_names = _tool_names(body.get("messages", []))
    for i, message in enumerate(body.get("messages", [])):
        _walk_message(message, ("messages", i), tool_names, slots)
    for i, tool in enumerate(body.get("tools") or []):
        _walk_tool(tool, ("tools", i), slots)
    return slots


def apply(body: dict[str, Any], replacements: dict[Path, str]) -> dict[str, Any]:
    out = copy.deepcopy(body)
    for path, text in replacements.items():
        target: Any = out
        for step in path[:-1]:
            target = target[step]
        target[path[-1]] = text
    return out


def _walk_system(system: Any, slots: list[Slot]) -> None:
    if system is None:
        return
    if isinstance(system, str):
        slots.append(Slot(("system",), Origin.SYSTEM, system))
        return
    if not isinstance(system, list):
        raise UnsupportedContent(("system",), "unsupported system value")
    for i, block in enumerate(system):
        if not isinstance(block, dict) or block.get("type") != "text":
            raise UnsupportedContent(("system", i), "unsupported system block")
        slots.append(Slot(("system", i, "text"), Origin.SYSTEM, block.get("text", "")))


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
    role = message.get("role")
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
    if kind == "text":
        slots.append(Slot((*path, "text"), text_origin, block.get("text", "")))
    elif kind == "tool_use":
        _walk_value(
            block.get("input"),
            (*path, "input"),
            Origin.TOOL_USE_INPUT,
            str(block.get("name")),
            slots,
        )
    elif kind == "tool_result":
        name = tool_names.get(str(block.get("tool_use_id")))
        _walk_tool_result(block.get("content"), (*path, "content"), name, slots)
    elif kind == "thinking":
        slots.append(Slot((*path, "thinking"), Origin.THINKING, block.get("thinking", "")))
    elif kind == "document":
        _walk_document(block, path, slots)
    else:
        raise UnsupportedContent(path, f"unsupported block type {kind!r}")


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
        slots.append(Slot((*path, k, "text"), Origin.TOOL_RESULT, block.get("text", ""), name))


def _walk_document(block: dict[str, Any], path: Path, slots: list[Slot]) -> None:
    for key in ("title", "context"):
        if isinstance(block.get(key), str):
            slots.append(Slot((*path, key), Origin.DOCUMENT, block[key]))
    source = block.get("source")
    if not isinstance(source, dict):
        raise UnsupportedContent((*path, "source"), "document without source")
    if source.get("type") == "text":
        slots.append(Slot((*path, "source", "data"), Origin.DOCUMENT, source.get("data", "")))
    elif source.get("type") == "content" and isinstance(source.get("content"), list):
        for k, inner in enumerate(source["content"]):
            if not isinstance(inner, dict) or inner.get("type") != "text":
                raise UnsupportedContent(
                    (*path, "source", "content", k), "unsupported document block"
                )
            slots.append(
                Slot(
                    (*path, "source", "content", k, "text"), Origin.DOCUMENT, inner.get("text", "")
                )
            )
    else:
        raise UnsupportedContent((*path, "source"), "document source cannot be inspected")


def _walk_tool(tool: Any, path: Path, slots: list[Slot]) -> None:
    if not isinstance(tool, dict) or tool.get("type", "custom") != "custom":
        raise UnsupportedContent(path, "unsupported tool definition")
    if isinstance(tool.get("description"), str):
        slots.append(Slot((*path, "description"), Origin.TOOL_DEFINITION, tool["description"]))
    _walk_value(
        tool.get("input_schema"),
        (*path, "input_schema"),
        Origin.TOOL_DEFINITION,
        tool.get("name"),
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
            _walk_value(inner, (*path, key), origin, name, slots)
    elif isinstance(value, list):
        for k, inner in enumerate(value):
            _walk_value(inner, (*path, k), origin, name, slots)
    else:
        raise UnsupportedContent(path, "unsupported value")
