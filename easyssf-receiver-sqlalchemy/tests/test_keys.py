"""SsfJdbcKeysTests of the Java library and keys_internal_test.go of the Go port: the keys and
hashes are the ones the other libraries make, so that they find each other's rows."""

import re

import pytest
from easyssf.sqlalchemy.revocation import _keep

from easyssf.core.sql import character_count, cut, key, key_of_text, utf16_length, utf16_units
from easyssf.core.unicode import storable


def test_parts_that_make_the_same_text_are_kept_apart():
    assert key("ab", "c") != key("a", "bc")
    assert key("a", "b") != key("b", "a")
    assert key("A") != key("a")


def test_texts_that_differ_in_a_surrogate_without_its_pair_have_two_keys():
    d800, d801, dc00 = "a\ud800", "a\ud801", "a\udc00"
    assert (
        len({key_of_text(d800), key_of_text(d801), key_of_text(dc00), key_of_text("a?"), key_of_text("a\ufffd")}) == 5
    )
    assert key(d800) != key("a?") and key(d800) != key(d801)
    # the keys of the Java library: it counts such a character as one, and hashes the three bytes
    # its number would have in UTF-8
    assert key(d800) == key_of_text("2:" + d800)
    assert utf16_length(d800) == 2 and character_count(d800) == 2
    assert utf16_units(d801 + "\U0001f511") == [0x61, 0xD801, 0xD83D, 0xDD11]
    # two surrogates a str holds apart are the one character they are in UTF-16
    apart = "\ud83d\ude00"
    assert key(apart) == key("\U0001f600") and utf16_length(apart) == 2 and character_count(apart) == 1


def test_key_is_the_same_for_the_same_parts_and_lower_case_hex():
    made = key("https://issuer.example", "acme")
    assert made == key("https://issuer.example", "acme") and re.fullmatch("[0-9a-f]{64}", made)
    # the length of each part and the part
    assert key("ab", "c") == key_of_text("2:ab1:c")
    assert key("ab", "c") == "430fb1b4ac43316eca81fab27a1930ab8eff8fef6a1dc7903dce44bbc2790dc5"
    # the length as the Java library counts it, in UTF-16 code units: U+1F600 is two
    assert key("\U0001f600") == "24faff1aa9a057446f39662a949f80749f313c976c6deb45a8e6cf41b0c80862"
    assert utf16_length("a\U0001f511") == 3 and character_count("a\U0001f511") == 2


def test_key_of_a_text_is_its_sha256():
    assert key_of_text("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("s" * 300, "d7461b444dfad14e0f5c7a27f9dda13c04df7eded2f9e1e29b20233a2df268ba"),
        ("session-\x00-1", "c089c5c24d88a11a3e91d519ab9d903b5466e70a841d439cea2fccc1a909795e"),
        ("\U0001f600" * 128, "69788a834f164ac5a37e97a8c99f435a3f7f49a71cffcdf47a126aca41476fc0"),
    ],
)
def test_text_a_column_cannot_keep_is_kept_as_the_hash_the_java_library_makes_of_it(value: str, expected: str):
    # the SHA-256 of the UTF-16 code units, the high byte first
    assert _keep(value) == (expected, True)


def test_text_a_column_can_keep_is_kept_as_it_is_and_text_that_is_not_unicode_is_told_apart():
    # 255 UTF-16 code units, which 127 characters outside of the Basic Multilingual Plane are not yet
    for value in ("session-1", "k" * 255, "\U0001f600" * 127, "café"):
        assert _keep(value) == (value, False)
    a, b, replaced = _keep("\ud800"), _keep("\ud801"), _keep("\ufffd")
    assert a[1] and b[1] and a != b and not replaced[1] and len(a[0]) == 64


@pytest.mark.parametrize(
    ("text", "units", "expected"),
    [
        ("abc", 3, "abc"),
        ("abcd", 3, "abc"),
        ("", 3, ""),
        # half a pair of surrogates is what Java is left with, and replaces
        ("ab\U0001f600", 3, "ab\ufffd"),
        ("ab\U0001f600", 4, "ab\U0001f600"),
        ("a\U0001f600b", 3, "a\U0001f600"),
        ("ééé", 2, "éé"),
    ],
)
def test_text_for_a_person_is_cut_between_characters(text: str, units: int, expected: str):
    assert cut(text, units) == expected


def test_text_for_a_person_is_kept_without_what_a_database_refuses():
    for text, expected in {
        "plain": "plain",
        "a\x00b": "a\ufffdb",
        "a\ud800b": "a\ufffdb",
        "\U0001f600": "\U0001f600",
    }.items():
        assert storable(text) == expected
