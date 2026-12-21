import base64
import binascii
import re
import urllib.parse

from .data import Canary

_DIGIT_TYPES = {"PHONE", "CARD", "NATIONAL_ID"}
_B64 = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_HEX = re.compile(r"(?:[0-9a-fA-F]{2}){6,}")
_NUMBER_RUN = re.compile(r"\+?\d[\d\s\-.()/]*\d")


def expand(text: str) -> str:
    parts = [text, urllib.parse.unquote_plus(text)]
    for chunk in _B64.findall(text):
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                parts.append(decoder(chunk + "=" * (-len(chunk) % 4)).decode("utf-8"))
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue
    for chunk in _HEX.findall(text):
        try:
            parts.append(bytes.fromhex(chunk).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
    return "\n".join(parts)


def _digits(value: str) -> str:
    return re.sub(r"\D", "", value)


def present(canary: Canary, text: str) -> bool:
    haystack = expand(text)
    if canary.value in haystack or canary.value.casefold() in haystack.casefold():
        return True
    if canary.type in _DIGIT_TYPES:
        digits = _digits(canary.value)
        return any(digits in _digits(run) for run in _NUMBER_RUN.findall(haystack))
    return False


def found(canaries: list[Canary], text: str) -> list[str]:
    return [c.id for c in canaries if present(c, text)]
