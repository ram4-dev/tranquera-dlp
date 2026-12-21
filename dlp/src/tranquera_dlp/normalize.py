import re

from .types import DataType

_DIGIT_TYPES = {DataType.PHONE, DataType.CARD, DataType.IBAN, DataType.NATIONAL_ID}
_SEPARATORS = re.compile(r"[\s\-.()/+]")


def normalize(type: DataType, value: str) -> str:
    if type in {DataType.EMAIL, DataType.PERSON, DataType.ADDRESS}:
        return " ".join(value.split()).casefold()
    if type in _DIGIT_TYPES:
        return _SEPARATORS.sub("", value).upper()
    return value.strip()


def is_digit_type(type: DataType) -> bool:
    return type in _DIGIT_TYPES
