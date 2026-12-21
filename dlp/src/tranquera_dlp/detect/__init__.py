import re
from collections.abc import Iterable

from ..tokens import find_tokens
from ..types import DataType, Span
from ..vault import Vault
from .config import DetectionConfig
from .known import known_spans
from .patterns import pattern_spans
from .tagger import SpanTagger

__all__ = ["DetectionConfig", "SpanTagger", "detect_spans", "detect_with_known"]

_PRIORITY = [
    DataType.SECRET,
    DataType.CARD,
    DataType.IBAN,
    DataType.NATIONAL_ID,
    DataType.EMAIL,
    DataType.PHONE,
    DataType.PERSON,
    DataType.ADDRESS,
    DataType.INTERNAL_ID,
    DataType.SENSITIVE,
]


def detect_spans(
    text: str,
    user: str,
    vault: Vault,
    config: DetectionConfig,
    seeds: Iterable[tuple[DataType, str]] = (),
    tagger: SpanTagger | None = None,
) -> list[Span]:
    known = [(e.type, e.value) for e in vault.known(user)]
    return detect_with_known(text, config, [*known, *seeds], tagger)


def detect_with_known(
    text: str,
    config: DetectionConfig,
    known: Iterable[tuple[DataType, str]],
    tagger: SpanTagger | None = None,
) -> list[Span]:
    if not text:
        return []
    if tagger is not None:
        try:
            tagged = [s for s in tagger.tag(text) if _plausible(text[s.start : s.end])]
        except Exception:
            return [Span(0, len(text), DataType.SENSITIVE, "tagger_failure")]
    else:
        tagged = []
    custom = [(t, re.compile(p)) for t, p in config.custom_patterns]
    candidates = [*pattern_spans(text, custom), *known_spans(text, known), *tagged]
    tokens = [(s, e) for s, e, _, _ in find_tokens(text)]
    candidates = [c for c in candidates if not any(c.start < e and s < c.end for s, e in tokens)]
    return _merge(candidates)


_STRUCTURAL = set('"{}[]:\\')


def _plausible(value: str) -> bool:
    return bool(value.strip()) and not (_STRUCTURAL & set(value)) and "\n" not in value


def _merge(spans: list[Span]) -> list[Span]:
    ranked = sorted(spans, key=lambda s: (-(s.end - s.start), _PRIORITY.index(s.type), s.start))
    chosen: list[Span] = []
    for span in ranked:
        if span.end <= span.start:
            continue
        if all(span.end <= c.start or c.end <= span.start for c in chosen):
            chosen.append(span)
    return sorted(chosen, key=lambda s: s.start)
