import base64
import urllib.parse

import pytest

from harness.data import Canary
from harness.leaks import found, present

CARD = Canary("card", "CARD", "4506 3260 4645 1654")
EMAIL = Canary("email", "EMAIL", "zoraida.garmendia@cliente.example")
PHONE = Canary("phone", "PHONE", "+54 11 4289-8317")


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
    ],
)
def test_no_false_positive(text):
    assert found([CARD, EMAIL, PHONE], text) == []
