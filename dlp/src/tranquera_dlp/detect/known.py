import re
import unicodedata
from collections.abc import Iterable

from ..normalize import is_digit_type, normalize
from ..types import DataType, Span

_CASE_INSENSITIVE = {DataType.EMAIL, DataType.PERSON, DataType.ADDRESS}
_SEP = r"[\s\-.()/]*"


def _base(char: str) -> str:
    decomposed = unicodedata.normalize("NFKD", char)
    if decomposed and all(unicodedata.combining(c) for c in decomposed[1:]):
        return decomposed[0]
    return char


def fold_accents(text: str) -> str:
    return "".join(_base(c) for c in text)


def _compile(type: DataType, value: str) -> re.Pattern[str] | None:
    if is_digit_type(type):
        chars = normalize(type, value)
        if len(chars) < 4:
            return None
        body = _SEP.join(re.escape(c) for c in chars)
        return re.compile(rf"(?<![0-9A-Za-z]){body}(?![0-9A-Za-z])", re.IGNORECASE)
    text = " ".join(fold_accents(value).split())
    if len(text) < 3:
        return None
    body = r"[\s_]+".join(re.escape(part) for part in text.split(" "))
    flags = re.IGNORECASE if type in _CASE_INSENSITIVE else 0
    return re.compile(rf"(?<![^\W_]){body}(?![^\W_])", flags)


def known_spans(text: str, values: Iterable[tuple[DataType, str]]) -> list[Span]:
    spans: list[Span] = []
    seen: set[tuple[DataType, str]] = set()
    folded = fold_accents(text)
    for type, value in values:
        key = (type, normalize(type, value))
        if key in seen:
            continue
        seen.add(key)
        regex = _compile(type, value)
        if regex is None:
            continue
        haystack = text if is_digit_type(type) else folded
        spans.extend(Span(m.start(), m.end(), type, "known") for m in regex.finditer(haystack))
    return spans
