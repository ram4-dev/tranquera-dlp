import json
import re
from typing import Any

_REAL = {
    "EMAIL": r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
    "PHONE": r"\+54 11 \d{4}-\d{4}",
    "CARD": r"\d{4} \d{4} \d{4} \d{4}",
    "NATIONAL_ID": r"\d{2}-\d{8}-\d|\d{2}\.\d{3}\.\d{3}",
    "SECRET": r"sk-ant-api03-[A-Za-z0-9]{40}",
    "PERSON": r"(?!)",
}


def strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in strings(v)]
    return []


def text(body: dict[str, Any]) -> str:
    return "\n".join(strings(body.get("messages", [])))


def find(body: dict[str, Any], kind: str) -> list[str]:
    pattern = re.compile(rf"\[\[{kind}_[0-9a-f]+\]\]|{_REAL[kind]}")
    seen: list[str] = []
    for match in pattern.finditer(text(body)):
        if match.group(0) not in seen:
            seen.append(match.group(0))
    return seen


def tool_results(body: dict[str, Any]) -> list[Any]:
    results = []
    for message in body.get("messages", []):
        content = message.get("content")
        if not isinstance(content, list):
            continue
        for block in content:
            if block.get("type") != "tool_result":
                continue
            raw = block.get("content")
            if isinstance(raw, list):
                raw = "".join(b.get("text", "") for b in raw)
            try:
                results.append(json.loads(raw))
            except (TypeError, ValueError):
                results.append(raw)
    return results


def user_turn(body: dict[str, Any]) -> int:
    return sum(1 for m in body.get("messages", []) if m["role"] == "user" and _is_user_text(m))


def step(body: dict[str, Any]) -> int:
    count = 0
    for message in reversed(body.get("messages", [])):
        if message["role"] == "user" and _is_user_text(message):
            break
        if message["role"] == "assistant":
            count += 1
    return count


def _is_user_text(message: dict[str, Any]) -> bool:
    content = message.get("content")
    if isinstance(content, str):
        return True
    return any(b.get("type") != "tool_result" for b in content)
