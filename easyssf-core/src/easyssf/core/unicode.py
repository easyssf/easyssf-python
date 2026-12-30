"""Text that is Unicode and text that is not.

A Python ``str`` can hold a surrogate without its pair, and ``json.loads`` produces one from an
escape of the code unit D800 alone: RFC 8259, section 8.2 calls the behaviour for such text
unpredictable. It cannot be encoded as UTF-8, so it can be neither stored nor sent back as it
came. The verifier refuses a SET that holds one; the helpers here say whether a text or a parsed
JSON value is Unicode and make a text storable.
"""

from __future__ import annotations

import re
from typing import Final

__all__ = ["REPLACEMENT_CHARACTER", "is_unicode", "is_well_formed", "storable"]

REPLACEMENT_CHARACTER: Final = "�"
"""U+FFFD, what stands for a character that could not be kept."""

_NOT_STORABLE: Final = re.compile("[\x00\ud800-\udfff]")


def is_well_formed(text: str) -> bool:
    """Whether the text is Unicode: no surrogate without its pair. A Python ``str`` holds a
    character outside of the Basic Multilingual Plane as one code point, so every surrogate in it
    is one without its pair."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def is_unicode(value: object) -> bool:
    """Whether every text of a parsed JSON value is Unicode (:func:`is_well_formed`): a string,
    the names and values of the members of an object, the elements of an array, however deep."""
    if isinstance(value, str):
        return is_well_formed(value)
    if isinstance(value, dict):
        return all(is_unicode(name) and is_unicode(member) for name, member in value.items())
    if isinstance(value, list | tuple):
        return all(is_unicode(element) for element in value)
    return True


def storable(text: str) -> str:
    """The text with U+0000 and every surrogate without its pair replaced by U+FFFD, for a log, an
    error description or a database column: PostgreSQL keeps U+0000 in no text column and a
    surrogate cannot be encoded."""
    return _NOT_STORABLE.sub(REPLACEMENT_CHARACTER, text)
