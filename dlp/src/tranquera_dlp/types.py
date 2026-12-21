from dataclasses import dataclass
from enum import StrEnum


class DataType(StrEnum):
    EMAIL = "EMAIL"
    PHONE = "PHONE"
    CARD = "CARD"
    IBAN = "IBAN"
    NATIONAL_ID = "NATIONAL_ID"
    PERSON = "PERSON"
    ADDRESS = "ADDRESS"
    SECRET = "SECRET"
    INTERNAL_ID = "INTERNAL_ID"
    SENSITIVE = "SENSITIVE"


@dataclass(frozen=True)
class Span:
    start: int
    end: int
    type: DataType
    detector: str
