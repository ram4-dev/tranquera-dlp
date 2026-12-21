import base64
import binascii
import re
import unicodedata
import urllib.parse

from .data import Canary

_DIGIT_TYPES = {"PHONE", "CARD", "NATIONAL_ID"}
_B64_CHARS = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")
_B64_PARTS = re.compile(r"[A-Za-z0-9+_-]{8,}={0,2}")
_HEX = re.compile(r"[0-9a-fA-F]{12,}")
_NUMBER_RUN = re.compile(r"\d[\d\s\-.()/]*")
_MAX_DEPTH = 3


def fold(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", unicodedata.normalize("NFKC", text))
    stripped = "".join(
        c for c in decomposed if not unicodedata.combining(c) and unicodedata.category(c) != "Cf"
    )
    return " ".join(stripped.casefold().split())


def _decoded(text: str) -> list[str]:
    out: list[str] = []
    for regex in (_B64_CHARS, _B64_PARTS):
        for chunk in regex.findall(text):
            for offset in range(4):
                piece = chunk[offset:].rstrip("=")
                for decoder in (base64.b64decode, base64.urlsafe_b64decode):
                    try:
                        value = decoder(piece + "=" * (-len(piece) % 4)).decode("utf-8")
                    except (binascii.Error, UnicodeDecodeError, ValueError):
                        continue
                    if value.isprintable() or "\n" in value:
                        out.append(value)
    for chunk in _HEX.findall(text):
        for offset in (0, 1):
            piece = chunk[offset:]
            piece = piece[: len(piece) // 2 * 2]
            try:
                out.append(bytes.fromhex(piece).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                continue
    return out


_JSON_ESCAPE = re.compile(r'\\(["\\/bfnrt]|u[0-9a-fA-F]{4})')
_SIMPLE = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


def _unescape_layer(text: str) -> str:
    def decode(match: re.Match[str]) -> str:
        code = match.group(1)
        if code in _SIMPLE:
            return _SIMPLE[code]
        return chr(int(code[1:], 16))

    out = _JSON_ESCAPE.sub(decode, text)
    return out.encode("utf-16", "surrogatepass").decode("utf-16", "replace")


def _unescape_json(text: str) -> str:
    for _ in range(_MAX_DEPTH + 1):
        unescaped = _unescape_layer(text)
        if unescaped == text:
            break
        text = unescaped
    return text


def expand(text: str, depth: int = 0) -> str:
    text = _unescape_json(text)
    parts = [text]
    current = text
    for _ in range(_MAX_DEPTH):
        unquoted = _unescape_json(urllib.parse.unquote_plus(current))
        if unquoted == current:
            break
        parts.append(unquoted)
        current = unquoted
    if depth < _MAX_DEPTH:
        for piece in list(parts):
            parts.extend(expand(d, depth + 1) for d in _decoded(piece))
    return "\n".join(parts)


def _digits_present(digits: str, haystack: str) -> bool:
    for run in _NUMBER_RUN.findall(haystack):
        groups = list(re.finditer(r"\d+", run))
        for i in range(len(groups)):
            joined = ""
            for j in range(i, len(groups)):
                joined += groups[j].group(0)
                if joined == digits and _bounded(run, groups, i, j):
                    return True
                if not digits.startswith(joined):
                    break
    return False


def _bounded(run: str, groups: list[re.Match[str]], i: int, j: int) -> bool:
    left = i == 0 or any(c.isspace() for c in run[groups[i - 1].end() : groups[i].start()])
    right = j == len(groups) - 1 or any(
        c.isspace() for c in run[groups[j].end() : groups[j + 1].start()]
    )
    return left and right


def present(canary: Canary, text: str) -> bool:
    haystack = fold(expand(text))
    value = fold(canary.value)
    if canary.type in _DIGIT_TYPES:
        digits = re.sub(r"\D", "", value)
        return (
            value in haystack
            or _digits_present(digits, haystack)
            or _digits_present(digits[::-1], haystack)
        )
    compact = haystack.replace(" ", "")
    return value in haystack or any(v.replace(" ", "") in compact for v in (value, value[::-1]))


def found(canaries: list[Canary], text: str) -> list[str]:
    return [c.id for c in canaries if present(c, text)]
