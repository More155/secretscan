"""Tests de secretscan.masking."""

import pytest

from secretscan.masking import (
    MASK_CHAR,
    MASK_LENGTH,
    MIN_LENGTH_TO_REVEAL,
    REVEALED_CHARS,
    mask_secret,
)

# Armado con fragmentos para que no quede una clave completa en el repo.
AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"


def test_long_value_keeps_only_the_edges() -> None:
    assert mask_secret(AWS_KEY) == "AKIA********MPLE"


@pytest.mark.parametrize(
    "value",
    ["", "a", "short", "x" * (MIN_LENGTH_TO_REVEAL - 1)],
)
def test_short_values_are_fully_masked(value: str) -> None:
    assert mask_secret(value) == MASK_CHAR * MASK_LENGTH


def test_value_at_threshold_reveals_edges() -> None:
    value = "ABCD" + "x" * 8 + "WXYZ"
    assert len(value) == MIN_LENGTH_TO_REVEAL
    assert mask_secret(value) == "ABCD********WXYZ"


@pytest.mark.parametrize(
    "value",
    ["a", "short", AWS_KEY, "z" * 200, "ñandú" * 4],
)
def test_masked_value_never_contains_the_original(value: str) -> None:
    assert value not in mask_secret(value)


@pytest.mark.parametrize("value", [AWS_KEY, "z" * 200, "ñandú" * 4])
def test_reveals_at_most_eight_characters(value: str) -> None:
    masked = mask_secret(value)
    revealed = [char for char in masked if char != MASK_CHAR]
    assert len(revealed) <= 2 * REVEALED_CHARS


def test_mask_length_does_not_depend_on_secret_length() -> None:
    assert len(mask_secret("a" * 20)) == len(mask_secret("a" * 200))


def test_unicode_values_are_masked_by_characters() -> None:
    assert mask_secret("ñandú" * 4) == "ñand********andú"
