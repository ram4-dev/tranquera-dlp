import pytest

from tranquera_dlp.detect.gliner_tagger import plausible
from tranquera_dlp.types import DataType


@pytest.mark.parametrize("value", ["Zoraida Garmendia", "Eustaquio", "María José Pérez"])
def test_names_are_kept(value):
    assert plausible(DataType.PERSON, value)


@pytest.mark.parametrize("value", ["You", "operator", "the operator", "Usted", "  "])
def test_pronouns_roles_and_lowercase_are_dropped(value):
    assert not plausible(DataType.PERSON, value)


def test_addresses_need_a_capital_or_digit():
    assert plausible(DataType.ADDRESS, "Calle Ombú 1234")
    assert not plausible(DataType.ADDRESS, "around the corner")
