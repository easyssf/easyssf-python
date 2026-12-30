"""Text as the tables keep it, and the key of a row.

The Java library measures and hashes text as UTF-16, the encoding of its strings, and so does this
module wherever a row has to be found by the applications of both. A Python ``str`` is code
points: a character outside of the Basic Multilingual Plane is one, where Java has two code units,
and a surrogate without its pair, which is no Unicode, is one as it is in Java.
"""

from __future__ import annotations

import hashlib

from easyssf.core.unicode import REPLACEMENT_CHARACTER

__all__ = ["character_count", "cut", "key", "key_of_text", "utf16_length", "utf16_units"]


def _paired(text: str) -> str:
    """The text with two surrogates that follow each other as the one character they are in
    UTF-16: a ``str`` can hold them apart, Java cannot."""
    if not any("\ud800" <= character <= "\udbff" for character in text):
        return text
    return text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "surrogatepass")


def key(*parts: str) -> str:
    """The key of a row: the SHA-256 of what the row is looked up by, in lower-case hex, 64
    characters (``SsfJdbcKeys.of`` in Java, with the same result). An issuer is a URL of any
    length, which is no column to put a unique index on; and a key that is hex compares the same
    under every collation, where the default ones of MySQL and MariaDB take A for a. The same
    parts in the same order give the same key, and no two lists of parts the same key."""
    # the length, in UTF-16 code units as Java counts them, keeps ("ab", "c") apart from ("a", "bc")
    return key_of_text("".join(f"{utf16_length(part)}:{part}" for part in parts))


def key_of_text(text: str) -> str:
    """The key of a text as it is, a document in a canonical form for instance: the SHA-256 of
    the text in UTF-8, in lower-case hex (``SsfJdbcKeys.ofText`` in Java). A surrogate without its
    pair, which is no Unicode, is hashed as the three bytes its number would have, which is what
    Java writes for it: two texts that differ in such a character have two keys, and the same
    ones in both libraries."""
    return hashlib.sha256(_paired(text).encode("utf-8", "surrogatepass")).hexdigest()


def utf16_length(text: str) -> int:
    """The length of the text in UTF-16 code units, which is how the Java library and the
    ``VARCHAR`` columns of most databases count. A surrogate without its pair counts as the one
    unit it is in Java."""
    text = _paired(text)
    return len(text) + sum(1 for character in text if character > "\uffff")


def character_count(text: str) -> int:
    """The length of the text in characters, code points, as PostgreSQL, MySQL and MariaDB count
    a ``VARCHAR``; a surrogate without its pair counts as one."""
    return len(_paired(text))


def utf16_units(text: str) -> list[int]:
    """The UTF-16 code units of the text; a surrogate without its pair is the unit it is in
    Java."""
    encoded = text.encode("utf-16-be", "surrogatepass")
    return [int.from_bytes(encoded[index : index + 2], "big") for index in range(0, len(encoded), 2)]


def cut(text: str, max_units: int) -> str:
    """The text cut to at most ``max_units`` UTF-16 code units, as the Java library does. Java
    cuts between code units and replaces half a surrogate pair that is left by U+FFFD; the result
    here is the same text: a character outside of the Basic Multilingual Plane that does not fit
    entirely becomes U+FFFD."""
    units = 0
    for index, character in enumerate(text):
        width = 2 if character > "\uffff" else 1
        if units + width > max_units:
            return text[:index] + (REPLACEMENT_CHARACTER if units < max_units else "")
        units += width
    return text
