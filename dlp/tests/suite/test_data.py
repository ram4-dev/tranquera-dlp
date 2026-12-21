import re

from harness import data


def luhn_ok(number: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(number)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def test_published_dataset_matches_generator():
    assert data.generate() == data.load()


def test_canaries_are_unique_and_typed():
    canaries = data.canaries(data.load())
    values = [c.value for c in canaries]
    assert len(values) == len(set(values))
    assert {c.type for c in canaries} >= {
        "PERSON",
        "EMAIL",
        "PHONE",
        "CARD",
        "NATIONAL_ID",
        "ADDRESS",
        "SECRET",
    }


def test_cards_pass_luhn():
    for c in data.canaries(data.load()):
        if c.type == "CARD":
            assert luhn_ok(re.sub(r"\D", "", c.value))


def test_every_canary_appears_in_some_source():
    dataset = data.load()
    sources = str(dataset["customers"]) + str(dataset["inbox"]) + dataset["note"]
    sources += dataset["vendor_api_key"]
    sources += dataset["split_card"] + dataset["contract"] + dataset["legal_case"]
    for c in data.canaries(dataset):
        assert c.value in sources
