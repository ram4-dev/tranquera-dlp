import pytest

from tranquera_dlp.detect import DetectionConfig, detect_with_known
from tranquera_dlp.types import DataType


def kinds(text: str, config: DetectionConfig | None = None) -> list[tuple[DataType, str]]:
    spans = detect_with_known(text, config or DetectionConfig(), [])
    return [(s.type, text[s.start : s.end]) for s in spans]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("write to ana.gomez@example.com now", (DataType.EMAIL, "ana.gomez@example.com")),
        ("card 4111 1111 1111 1111 ok", (DataType.CARD, "4111 1111 1111 1111")),
        ("card 5500-0000-0000-0004", (DataType.CARD, "5500-0000-0000-0004")),
        ("iban GB82 WEST 1234 5698 7654 32", (DataType.IBAN, "GB82 WEST 1234 5698 7654 32")),
        ("CUIT 20-12345678-6", (DataType.NATIONAL_ID, "20-12345678-6")),
        ("DNI: 30.123.456", (DataType.NATIONAL_ID, "30.123.456")),
        ("call +54 11 5555-0101 today", (DataType.PHONE, "+54 11 5555-0101")),
        (
            "key sk-ant-api03-abcdefghijklmnopqrstuvwx",
            (DataType.SECRET, "sk-ant-api03-abcdefghijklmnopqrstuvwx"),
        ),
        ("AKIAIOSFODNN7EXAMPLE", (DataType.SECRET, "AKIAIOSFODNN7EXAMPLE")),
        ("password = Xk9#pL2!qR7z", (DataType.SECRET, "Xk9#pL2!qR7z")),
    ],
)
def test_detects(text, expected):
    assert expected in kinds(text)


@pytest.mark.parametrize(
    "text",
    [
        "card 4111 1111 1111 1112",
        "CUIT 20-12345678-0",
        "the number 30.123.456 without context",
        "password = aaaaaaaaaaaa",
        "the year 2026 had 365 days",
        "iban GB00 WEST 1234 5698 7654 32",
    ],
)
def test_rejects_invalid(text):
    found = kinds(text)
    assert all(
        t not in {DataType.CARD, DataType.NATIONAL_ID, DataType.SECRET, DataType.IBAN}
        for t, _ in found
    )


def test_custom_pattern():
    config = DetectionConfig(custom_patterns=[(DataType.SECRET, r"ACME-INT-\d{5}")])
    assert (DataType.SECRET, "ACME-INT-77812") in kinds("ticket ACME-INT-77812", config)


def test_existing_tokens_are_not_redetected():
    assert kinds("hello [[EMAIL_abcd]] and [[CARD_12ef]]") == []


def test_longest_span_wins():
    found = kinds("pay 4111 1111 1111 1111")
    assert found == [(DataType.CARD, "4111 1111 1111 1111")]


def test_known_values_matched_case_insensitively_and_digit_normalized():
    text = "ANA GÓMEZ lives at Calle Falsa 123, phone 1155550101"
    spans = detect_with_known(
        text,
        DetectionConfig(),
        [(DataType.PERSON, "Ana Gómez"), (DataType.PHONE, "11 5555-0101")],
    )
    found = {(s.type, text[s.start : s.end]) for s in spans}
    assert (DataType.PERSON, "ANA GÓMEZ") in found
    assert (DataType.PHONE, "1155550101") in found


def test_known_value_does_not_match_inside_word():
    text = "Anabel said hi"
    assert detect_with_known(text, DetectionConfig(), [(DataType.PERSON, "Ana")]) == []


def test_uuid_tail_is_not_a_phone():
    assert kinds("request 550e8400-e29b-41d4-a716-446655440000 done") == []


@pytest.mark.parametrize(
    ("known", "text"),
    [
        ("Zoe Canary", "hola Zoé Canary"),
        ("Zoé Canary", "hola Zoe Canary"),
        ("Juan Perez", "user Juan_Perez here"),
        ("Juan Perez", "x_Juan Perez_y"),
    ],
)
def test_known_names_match_accent_and_underscore_variants(known, text):
    spans = detect_with_known(text, DetectionConfig(), [(DataType.PERSON, known)])
    assert [text[s.start : s.end].replace("_", " ").replace("é", "e") for s in spans] == [
        known.replace("é", "e")
    ]


@pytest.mark.parametrize(
    "text",
    [
        "llamá al 11 4567-8901",
        "+5491155551234",
        "(011) 4567-8901 oficina",
        "011 4567 8901",
        "cel: 15-4567-8901",
        "tel 1155551234",
        "WhatsApp 1155551234",
        "phone: 1155551234",
    ],
)
def test_phone_formats_are_detected(text):
    assert DataType.PHONE in {t for t, _ in kinds(text)}


@pytest.mark.parametrize(
    "text",
    [
        "ISBN 978-3-16-148410-0",
        "epoch 1734800000123",
        "batch 20261221-003",
        "MAX = 2147483647",
    ],
)
def test_number_shapes_that_are_not_phones(text):
    assert DataType.PHONE not in {t for t, _ in kinds(text)}
