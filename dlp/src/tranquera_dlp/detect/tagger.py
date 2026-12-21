from typing import Protocol

from ..types import Span


class SpanTagger(Protocol):
    def tag(self, text: str) -> list[Span]: ...
