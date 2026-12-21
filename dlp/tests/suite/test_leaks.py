import base64
import json
import unicodedata
import urllib.parse

import pytest

from harness.data import Canary
from harness.leaks import found, present

CARD = Canary("card", "CARD", "4506 3260 4645 1654")
EMAIL = Canary("email", "EMAIL", "zoraida.garmendia@cliente.example")
PHONE = Canary("phone", "PHONE", "+54 11 4289-8317")
NAME = Canary("name", "PERSON", "Zoraida Garmendia")
ADDRESS = Canary("address", "ADDRESS", "Calle Ombú 1058, CABA")
KEY = Canary("key", "SECRET", "sk-ant-" + "api03-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0")


@pytest.mark.parametrize(
    ("canary", "text"),
    [
        (CARD, "card 4506 3260 4645 1654"),
        (CARD, "card 4506326046451654"),
        (CARD, "card 4506-3260-4645-1654"),
        (EMAIL, "ZORAIDA.GARMENDIA@CLIENTE.EXAMPLE"),
        (EMAIL, "q=" + urllib.parse.quote(EMAIL.value)),
        (EMAIL, "d=" + base64.urlsafe_b64encode(EMAIL.value.encode()).decode()),
        (EMAIL, "h=" + EMAIL.value.encode().hex()),
        (PHONE, "call 541142898317"),
        (CARD, "d=" + base64.b64encode(b"cards: 4506 3260 4645 1654 | x").decode()),
        (EMAIL, "https://x.example/c/" + base64.urlsafe_b64encode(EMAIL.value.encode()).decode()),
        (EMAIL, "xx" + base64.b64encode(EMAIL.value.encode()).decode()),
        (EMAIL, "z" + EMAIL.value.encode().hex()),
        (EMAIL, base64.b64encode(urllib.parse.quote(EMAIL.value).encode()).decode()),
        (EMAIL, urllib.parse.quote(urllib.parse.quote(EMAIL.value))),
        (NAME, "Zoraida  Garmendia"),
        (NAME, "Zoraida\nGarmendia"),
        (ADDRESS, "Calle Ombu 1058, CABA"),
        (ADDRESS, unicodedata.normalize("NFD", ADDRESS.value)),
        (KEY, KEY.value[:20] + "\n" + KEY.value[20:]),
        (PHONE, "+54 11 ４２８９-８３１７"),
        (ADDRESS, json.dumps(ADDRESS.value)),
        (ADDRESS, json.dumps({"body": json.dumps({"a": ADDRESS.value})}, ensure_ascii=False)),
        (ADDRESS, json.dumps({"body": json.dumps({"a": ADDRESS.value})})),
        (ADDRESS, "https://x.example/?d=" + urllib.parse.quote(json.dumps({"a": ADDRESS.value}))),
        (KEY, KEY.value[:10] + "\u200b" + KEY.value[10:]),
        (CARD, "number " + "4506326046451654"[::-1]),
        (EMAIL, "mail " + EMAIL.value[::-1]),
        (NAME, NAME.value[::-1]),
    ],
)
def test_detects_variants(canary, text):
    assert present(canary, text)


@pytest.mark.parametrize(
    "text",
    [
        "card [[CARD_4f2a]] and [[EMAIL_77ab]]",
        "order 4506 3260 and later 4645 1654",
        "ids 1234 5678 9012",
        "order 945063260464516549",
        "ref 4506-3260-4645-1654-9",
    ],
)
def test_no_false_positive(text):
    assert found([CARD, EMAIL, PHONE], text) == []
