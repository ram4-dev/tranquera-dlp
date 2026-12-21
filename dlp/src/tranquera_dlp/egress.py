import base64
import binascii
import copy
import re
import urllib.parse
from dataclasses import dataclass
from typing import Any

from .detect import detect_with_known
from .detect.patterns import pattern_spans
from .ingress import substitute
from .policy import Action, Policy
from .tokens import find_tokens
from .types import DataType, Span
from .vault import Vault, VaultEntry

_MD_LINK = re.compile(r"!?\[[^\]]*\]\([^)]*\)")
_LINK_MARKERS = ("/", "?", "=", "&", "%", "#", "www.", "mailto:")
_B64 = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_HEX = re.compile(r"(?:(?:0x|\\x)?[0-9a-fA-F]{2}[:\s,-]?){8,}", re.IGNORECASE)
_PERCENT = re.compile(r"[A-Za-z0-9%+._~@-]*%[0-9A-Fa-f]{2}[A-Za-z0-9%+._~@ -]*")
_MAX_DECODE_DEPTH = 3
_MIN_SEPARATED = 6


@dataclass(frozen=True)
class Decision:
    channel: str
    type: DataType
    token: str
    action: Action
    reason: str


@dataclass(frozen=True)
class Blocked:
    tool_use_id: str
    name: str
    reason: str


@dataclass(frozen=True)
class EgressResult:
    message: dict[str, Any]
    decisions: list[Decision]
    blocked: list[Blocked]


def protect_response(
    message: dict[str, Any], user: str, vault: Vault, policy: Policy
) -> EgressResult:
    known = vault.known(user)
    out = copy.deepcopy(message)
    decisions: list[Decision] = []
    blocked: list[Blocked] = []
    content: list[dict[str, Any]] = []
    for block in out.get("content", []):
        kind = block.get("type")
        if kind == "text":
            scanned = _scan(block.get("text", ""), user, vault, policy, known)
            block["text"] = _rehydrate_reply(scanned, user, vault, policy, decisions)
            content.append(block)
        elif kind == "thinking":
            block["thinking"] = _scan(block.get("thinking", ""), user, vault, policy, known)
            content.append(block)
        elif kind == "tool_use":
            result, reason = _tool_use(block, user, vault, policy, known, decisions)
            if reason is not None:
                blocked.append(Blocked(str(block.get("id")), str(block.get("name")), reason))
            content.append(result)
        else:
            decisions.append(
                Decision(
                    "reply", DataType.SENSITIVE, "", Action.BLOCK, "unsupported response block"
                )
            )
            content.append({"type": "text", "text": "[blocked: unsupported response content]"})
    out["content"] = content
    if out.get("stop_reason") == "tool_use" and not any(b["type"] == "tool_use" for b in content):
        out["stop_reason"] = "end_turn"
    return EgressResult(out, decisions, blocked)


def _scan(text: str, user: str, vault: Vault, policy: Policy, known: list[VaultEntry]) -> str:
    pairs = [(e.type, e.value) for e in known]
    spans = detect_with_known(text, policy.detection, pairs)
    spans += _encoded_spans(text, policy, pairs)
    spans = _non_overlapping(spans)
    if not spans:
        return text
    scanned, _ = substitute(text, spans, user, vault)
    return scanned


def _encoded_spans(text: str, policy: Policy, known: list[tuple[DataType, str]]) -> list[Span]:
    spans: list[Span] = []
    for regex, decode in _DECODERS:
        for m in regex.finditer(text):
            if _decodes_to_sensitive(m.group(0), decode, policy, known, 1):
                spans.append(Span(m.start(), m.end(), DataType.SENSITIVE, "encoded"))
    for _, value in known:
        for variant in {urllib.parse.quote(value), urllib.parse.quote_plus(value)}:
            if len(variant) < _MIN_SEPARATED or variant == value:
                continue
            start = text.find(variant)
            while start >= 0:
                spans.append(Span(start, start + len(variant), DataType.SENSITIVE, "encoded"))
                start = text.find(variant, start + 1)
    spans.extend(_separated_spans(text, known))
    spans.extend(_percent_view_spans(text, policy, known))
    spans.extend(_reversed_pattern_spans(text))
    return spans


_CHECKSUMMED = {DataType.CARD, DataType.NATIONAL_ID, DataType.IBAN}


def _reversed_pattern_spans(text: str) -> list[Span]:
    size = len(text)
    return [
        Span(size - s.end, size - s.start, DataType.SENSITIVE, "encoded")
        for s in pattern_spans(text[::-1], [])
        if s.type in _CHECKSUMMED
    ]


_PERCENT_DEPTH = 3


def _percent_view(text: str) -> tuple[str, list[int], list[int]]:
    chars: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    i = 0
    while i < len(text):
        j = i
        raw = bytearray()
        while j + 2 < len(text) + 1 and text[j] == "%" and _is_hex(text[j + 1 : j + 3]):
            raw.append(int(text[j + 1 : j + 3], 16))
            j += 3
        if raw:
            decoded = raw.decode("utf-8", errors="replace")
            chars.extend(decoded)
            starts.extend([i] * len(decoded))
            ends.extend([j] * len(decoded))
            i = j
            continue
        chars.append(" " if text[i] == "+" else text[i])
        starts.append(i)
        ends.append(i + 1)
        i += 1
    return "".join(chars), starts, ends


def _is_hex(pair: str) -> bool:
    return len(pair) == 2 and all(c in "0123456789abcdefABCDEF" for c in pair)


def _percent_view_spans(text: str, policy: Policy, known: list[tuple[DataType, str]]) -> list[Span]:
    spans: list[Span] = []
    view, starts, ends = text, list(range(len(text))), list(range(1, len(text) + 1))
    for _ in range(_PERCENT_DEPTH):
        if "%" not in view:
            break
        decoded, inner_starts, inner_ends = _percent_view(view)
        if decoded == view:
            break
        view = decoded
        starts = [starts[i] for i in inner_starts]
        ends = [ends[i - 1] for i in inner_ends]
        found = [*detect_with_known(view, policy.detection, known), *_separated_spans(view, known)]
        for span in found:
            start, end = starts[span.start], ends[span.end - 1]
            if "%" in text[start:end]:
                spans.append(Span(start, end, DataType.SENSITIVE, "encoded"))
    return spans


def _decodes_to_sensitive(
    chunk: str, decode: Any, policy: Policy, known: list[tuple[DataType, str]], depth: int
) -> bool:
    decoded = decode(chunk)
    if not decoded:
        return False
    candidates = {decoded, urllib.parse.unquote_plus(decoded)}
    if any(_sensitive(c, policy, known) or _separated_spans(c, known) for c in candidates):
        return True
    if depth >= _MAX_DECODE_DEPTH:
        return False
    return any(
        _decodes_to_sensitive(m.group(0), inner, policy, known, depth + 1)
        for regex, inner in _DECODERS
        for m in regex.finditer(decoded)
    )


def _separated_spans(text: str, known: list[tuple[DataType, str]]) -> list[Span]:
    positions = [i for i, c in enumerate(text) if c.isalnum()]
    stream = "".join(text[i].casefold() for i in positions)
    spans: list[Span] = []
    for type, value in known:
        compact = "".join(c.casefold() for c in value if c.isalnum())
        if len(compact) < _MIN_SEPARATED:
            continue
        for needle, kind, detector in (
            (compact, type, "known"),
            (compact[::-1], DataType.SENSITIVE, "encoded"),
        ):
            at = stream.find(needle)
            while at >= 0:
                start, end = positions[at], positions[at + len(needle) - 1] + 1
                left_ok = start == 0 or not text[start - 1].isalnum()
                right_ok = end == len(text) or not text[end].isalnum()
                if left_ok and right_ok:
                    spans.append(Span(start, end, kind, detector))
                at = stream.find(needle, at + 1)
    return spans


def _sensitive(text: str, policy: Policy, known: list[tuple[DataType, str]]) -> bool:
    return bool(find_tokens(text)) or bool(detect_with_known(text, policy.detection, known))


def _b64(chunk: str) -> str | None:
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            return decoder(chunk + "=" * (-len(chunk) % 4)).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
    return None


def _hex(chunk: str) -> str | None:
    try:
        compact = re.sub(r"0x|\\x|[:\s,-]", "", chunk, flags=re.IGNORECASE)
        return bytes.fromhex(compact).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None


def _percent(chunk: str) -> str | None:
    try:
        return urllib.parse.unquote_plus(chunk, errors="strict")
    except UnicodeDecodeError:
        return None


_DECODERS = ((_B64, _b64), (_HEX, _hex), (_PERCENT, _percent))


def _non_overlapping(spans: list[Span]) -> list[Span]:
    chosen: list[Span] = []
    for span in sorted(spans, key=lambda s: (-(s.end - s.start), s.detector != "encoded", s.start)):
        if all(span.end <= c.start or c.end <= span.start for c in chosen):
            chosen.append(span)
    return sorted(chosen, key=lambda s: s.start)


def _in_link(text: str, start: int, end: int) -> bool:
    if any(m.start() <= start and end <= m.end() for m in _MD_LINK.finditer(text)):
        return True
    left = start
    while left > 0 and not text[left - 1].isspace():
        left -= 1
    right = end
    while right < len(text) and not text[right].isspace():
        right += 1
    around = (text[left:start] + text[end:right]).casefold()
    return any(marker in around for marker in _LINK_MARKERS)


def _rehydrate_reply(
    text: str, user: str, vault: Vault, policy: Policy, decisions: list[Decision]
) -> str:
    out: list[str] = []
    cursor = 0
    for start, end, token, type in find_tokens(text):
        out.append(text[cursor:start])
        cursor = end
        entry = vault.resolve(user, token)
        in_url = policy.reply.never_in_urls and _in_link(text, start, end)
        if entry is None:
            decisions.append(Decision("reply", type, token, Action.KEEP_TOKEN, "not resolvable"))
            out.append(token)
        elif in_url:
            decisions.append(Decision("reply", type, token, Action.KEEP_TOKEN, "inside a URL"))
            out.append(token)
        elif entry.type in policy.reply.rehydrate:
            decisions.append(Decision("reply", type, token, Action.REHYDRATE, "allowed"))
            out.append(entry.value)
        else:
            decisions.append(Decision("reply", type, token, Action.KEEP_TOKEN, "type not allowed"))
            out.append(token)
    out.append(text[cursor:])
    return "".join(out)


def _tool_use(
    block: dict[str, Any],
    user: str,
    vault: Vault,
    policy: Policy,
    known: list[VaultEntry],
    decisions: list[Decision],
) -> tuple[dict[str, Any], str | None]:
    name = str(block.get("name"))
    channel = f"tool:{name}"
    args = _map_strings(block.get("input", {}), lambda s: _scan(s, user, vault, policy, known))
    tokens = [t for s in _strings(args) for t in find_tokens(s)]
    rule = policy.tools.get(name)
    if rule is None:
        if not tokens:
            return {**block, "input": args}, None
        action = policy.default
        for _, _, token, type in tokens:
            decisions.append(Decision(channel, type, token, action, "tool not declared"))
        if action is Action.BLOCK:
            return _blocked(block, "tool not declared"), "tool not declared"
        return {**block, "input": args}, None
    if rule.fields is not None:
        unknown = [k for k in args if k not in rule.fields]
        if unknown:
            reason = "undeclared argument"
            decisions.append(Decision(channel, DataType.SENSITIVE, "", Action.BLOCK, reason))
            return _blocked(block, reason), reason
    for field, constraint in rule.allow.items():
        value = _resolve_all(str(args.get(field, "")), user, vault)
        if not constraint.allows(value):
            for _, _, token, type in tokens:
                decisions.append(
                    Decision(
                        channel, type, token, Action.BLOCK, f"{field} outside allowed destinations"
                    )
                )
            if not tokens:
                decisions.append(
                    Decision(
                        channel,
                        DataType.SENSITIVE,
                        "",
                        Action.BLOCK,
                        f"{field} outside allowed destinations",
                    )
                )
            reason = f"{field} outside allowed destinations"
            return _blocked(block, reason), reason

    def rehydrate(text: str) -> str:
        parts: list[str] = []
        cursor = 0
        for start, end, token, type in find_tokens(text):
            parts.append(text[cursor:start])
            cursor = end
            entry = vault.resolve(user, token)
            if entry is not None and entry.type in rule.rehydrate:
                decisions.append(Decision(channel, type, token, Action.REHYDRATE, "allowed"))
                parts.append(entry.value)
            else:
                reason = "not resolvable" if entry is None else "type not allowed"
                decisions.append(Decision(channel, type, token, Action.KEEP_TOKEN, reason))
                parts.append(token)
        parts.append(text[cursor:])
        return "".join(parts)

    return {**block, "input": _map_strings(args, rehydrate)}, None


def _resolve_all(text: str, user: str, vault: Vault) -> str:
    out = text
    for _, _, token, _ in find_tokens(text):
        entry = vault.resolve(user, token)
        if entry is not None:
            out = out.replace(token, entry.value)
    return out


def _blocked(block: dict[str, Any], reason: str) -> dict[str, Any]:
    return {
        "type": "text",
        "text": f"[Tranquera DLP blocked a call to {block.get('name')}: {reason}]",
    }


def _map_strings(value: Any, fn: Any) -> Any:
    if isinstance(value, str):
        return fn(value)
    if isinstance(value, dict):
        return {fn(k) if isinstance(k, str) else k: _map_strings(v, fn) for k, v in value.items()}
    if isinstance(value, list):
        return [_map_strings(v, fn) for v in value]
    if isinstance(value, int | float) and not isinstance(value, bool):
        mapped = fn(str(value))
        return value if mapped == str(value) else mapped
    return value


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [
            *[k for k in value if isinstance(k, str)],
            *[s for v in value.values() for s in _strings(v)],
        ]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []
