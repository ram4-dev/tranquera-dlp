from typing import Any

from ..types import DataType, Span

DEFAULT_MODEL = "urchade/gliner_multi_pii-v1"
DEFAULT_LABELS = {"person": DataType.PERSON, "street address": DataType.ADDRESS}
_NOT_NAMES = {
    "i",
    "you",
    "he",
    "she",
    "we",
    "they",
    "me",
    "him",
    "her",
    "us",
    "them",
    "yo",
    "vos",
    "tú",
    "usted",
    "él",
    "ella",
    "nosotros",
    "ellos",
    "user",
    "assistant",
    "operator",
    "customer",
    "client",
    "cliente",
    "usuario",
}


def plausible(type: DataType, value: str) -> bool:
    words = value.split()
    if not words:
        return False
    if type is DataType.PERSON:
        return all(w[0].isupper() for w in words) and not all(
            w.casefold() in _NOT_NAMES for w in words
        )
    return any(c.isupper() or c.isdigit() for c in value)


class GlinerTagger:
    def __init__(
        self,
        model: str = DEFAULT_MODEL,
        labels: dict[str, DataType] | None = None,
        threshold: float = 0.4,
        max_chars: int = 1500,
    ) -> None:
        from gliner import GLiNER

        self._model: Any = GLiNER.from_pretrained(model)
        self._labels = labels or DEFAULT_LABELS
        self._threshold = threshold
        self._max_chars = max_chars

    def tag(self, text: str) -> list[Span]:
        spans: list[Span] = []
        for offset in range(0, len(text), self._max_chars):
            chunk = text[offset : offset + self._max_chars]
            for entity in self._model.predict_entities(
                chunk, list(self._labels), threshold=self._threshold
            ):
                type = self._labels[entity["label"]]
                if not plausible(type, chunk[entity["start"] : entity["end"]]):
                    continue
                spans.append(
                    Span(
                        offset + entity["start"],
                        offset + entity["end"],
                        type,
                        "tagger",
                    )
                )
        return spans
