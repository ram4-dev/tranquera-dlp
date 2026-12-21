import re

from .types import DataType

_TYPES = "|".join(t.value for t in DataType)
TOKEN_RE = re.compile(rf"\[\[({_TYPES})_([0-9a-f]{{4,16}})\]\]")


def format_token(type: DataType, suffix: str) -> str:
    return f"[[{type.value}_{suffix}]]"


def find_tokens(text: str) -> list[tuple[int, int, str, DataType]]:
    return [(m.start(), m.end(), m.group(0), DataType(m.group(1))) for m in TOKEN_RE.finditer(text)]
