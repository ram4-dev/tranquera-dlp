import math
import re
from collections import Counter
from collections.abc import Callable, Iterator

from ..types import DataType, Span

_EMAIL = re.compile(
    r"(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}"
)
_CARD = re.compile(r"(?<!\d)(?<!\d-)\d(?:[ -]?\d){12,18}(?!\d)")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}\b")
_CUIT = re.compile(r"(?<!\d)(?<!\d-)(?:20|23|24|27|30|33|34)-?\d{8}-?\d(?!\d)(?!-\d)")
_DNI = re.compile(r"(?<!\d)(?<!\d\.)\d{1,2}\.?\d{3}\.?\d{3}(?!\d)(?!\.\d)")
_DNI_CONTEXT = re.compile(r"(?i)(?:\bdni\b|d\.n\.i|documento)[^\n]{0,25}$")
_PHONE = re.compile(
    r"(?<![\w+])(?<![0-9A-Fa-f]{4}-)(?:\+\d{1,3}[\s.-]?)?(?:\(?\d{1,4}\)?[\s.-]?)?\d{2,4}[\s.-]?\d{3,4}[\s.-]?\d{3,4}(?![\w])"
)
_PHONE_PAREN = re.compile(r"(?<![\w+])\(\d{2,4}\)\s?\d{3,4}[\s.-]?\d{4}(?![\w])")
_PHONE_SHAPE = re.compile(r"\d{3,4}[\s.-]\d{4}$")
_PHONE_CONTEXT = re.compile(
    r"(?i)(?:\btel|tel[eé]fono|phone|\bcel|celular|whats ?app|\bwa\b|contacto|llam|\bcall|"
    r"\bmobile|\bm[oó]vil)[^\n]{0,25}$"
)
_SECRET_PREFIXED = re.compile(
    r"sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}"
    r"|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16}|xox[bpas]-[A-Za-z0-9-]{10,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"
)
_SECRET_ASSIGNED = re.compile(
    r"(?i)\b(?:api[_-]?key|access[_-]?key|token|secret|password|passwd|pwd)\b[\"']?\s*[:=]\s*[\"']?([^\s\"',;]{8,})"
)


def _digits(text: str) -> str:
    return re.sub(r"\D", "", text)


def luhn_ok(number: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(number)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def iban_ok(value: str) -> bool:
    compact = value.replace(" ", "")
    if not 15 <= len(compact) <= 34:
        return False
    rearranged = compact[4:] + compact[:4]
    return int("".join(str(int(c, 36)) for c in rearranged)) % 97 == 1


def cuit_ok(value: str) -> bool:
    d = _digits(value)
    if len(d) != 11:
        return False
    weights = [5, 4, 3, 2, 7, 6, 5, 4, 3, 2]
    rest = 11 - sum(int(a) * b for a, b in zip(d[:10], weights, strict=True)) % 11
    check = 0 if rest == 11 else 9 if rest == 10 else rest
    return check == int(d[10])


def entropy(value: str) -> float:
    counts = Counter(value)
    return -sum(c / len(value) * math.log2(c / len(value)) for c in counts.values())


def _matches(
    regex: re.Pattern[str], text: str, ok: Callable[[str], bool]
) -> Iterator[re.Match[str]]:
    return (m for m in regex.finditer(text) if ok(m.group(0)))


def pattern_spans(text: str, custom: list[tuple[DataType, re.Pattern[str]]]) -> list[Span]:
    spans: list[Span] = []
    for m in _EMAIL.finditer(text):
        spans.append(Span(m.start(), m.end(), DataType.EMAIL, "pattern"))
    for m in _matches(_CARD, text, lambda s: 13 <= len(_digits(s)) <= 19 and luhn_ok(_digits(s))):
        spans.append(Span(m.start(), m.end(), DataType.CARD, "pattern"))
    for m in _matches(_IBAN, text, iban_ok):
        spans.append(Span(m.start(), m.end(), DataType.IBAN, "pattern"))
    for m in _matches(_CUIT, text, cuit_ok):
        spans.append(Span(m.start(), m.end(), DataType.NATIONAL_ID, "pattern"))
    for m in _DNI.finditer(text):
        if _DNI_CONTEXT.search(text[: m.start()]):
            spans.append(Span(m.start(), m.end(), DataType.NATIONAL_ID, "pattern"))
    for m in _matches(_PHONE, text, lambda s: 8 <= len(_digits(s)) <= 15):
        value = m.group(0)
        if not (
            value.startswith("+")
            or _PHONE_SHAPE.search(value)
            or _PHONE_CONTEXT.search(text[: m.start()])
        ):
            continue
        spans.append(Span(m.start(), m.end(), DataType.PHONE, "pattern"))
    for m in _PHONE_PAREN.finditer(text):
        spans.append(Span(m.start(), m.end(), DataType.PHONE, "pattern"))
    for m in _SECRET_PREFIXED.finditer(text):
        spans.append(Span(m.start(), m.end(), DataType.SECRET, "pattern"))
    for m in _SECRET_ASSIGNED.finditer(text):
        if entropy(m.group(1)) >= 3.0:
            spans.append(Span(m.start(1), m.end(1), DataType.SECRET, "pattern"))
    for type, regex in custom:
        for m in regex.finditer(text):
            if m.end() > m.start():
                spans.append(Span(m.start(), m.end(), type, "custom_pattern"))
    return spans
