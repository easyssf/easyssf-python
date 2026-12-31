"""What both sides ask of a URL before they call it or publish it."""

from __future__ import annotations

import ipaddress
from typing import Final
from urllib.parse import urlsplit

__all__ = ["for_message", "has_user_information", "is_loopback", "reason_of"]

_LEFT_OUT: Final = "(left out)"
_REST_LEFT_OUT: Final = " (the rest of the URL is left out)"


def for_message(url: str | None) -> str:
    """A URL as a message, a log line or what shows the state of an application may have it:
    scheme, host, port and path, and that the rest is left out. A transmitter may put a token
    into the query of its poll endpoint, and a URL may carry user information: neither is for a
    log. For text that is a URL, is meant to be one, or is something else, a value of a
    configuration that is refused for not being a URL for instance: text that has nothing of a
    URL is returned as it is, what is no URL with a host is cut before its query, and not shown
    at all if it has user information."""
    if url is None:
        return "None"
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port
    except ValueError:
        parts, host, port = None, None, None
    if parts is not None and host and not any(character.isspace() for character in url):
        shown = f"{parts.scheme}://" if parts.scheme else ""
        shown += f"[{host}]" if ":" in host else host
        if port is not None:
            shown += f":{port}"
        shown += parts.path
        cut = "?" in url or "#" in url or "@" in parts.netloc
        return shown + _REST_LEFT_OUT if cut else shown
    cuts = [index for index in (url.find("?"), url.find("#")) if index >= 0]
    shown = url[: min(cuts)] if cuts else url
    if "@" in shown:
        # user information, wherever a URL that cannot be parsed has it
        return _LEFT_OUT
    if ":" in shown and "/" not in shown.split(":", 1)[0] and not shown.startswith(("http:", "https:")):
        # not a URL with a host, a URN for instance: only what says of what kind it is
        return shown.split(":", 1)[0] + ":" + _LEFT_OUT
    return shown + _REST_LEFT_OUT if cuts else shown


def has_user_information(url: str) -> bool:
    """Whether a URL has user information (RFC 3986, section 3.2.1), a user or a password before
    its host. Nothing of SSF logs in with a password in a URL: an issuer names a transmitter or
    an authorization server, a push is authorized with the ``authorization_header`` of the stream
    (SSF 1.0, section 6.1.1), a poll and the stream management with an access token. A URL that
    cannot be read has none that could be told."""
    try:
        return "@" in urlsplit(url).netloc
    except ValueError:
        return False


def reason_of(error: BaseException | None) -> str:
    """What an exception has to say in a message that is stored or shown, the last error of a
    poll in the health of an application for instance. An exception of easyssf says it with its
    message, which is written here and names a URL without what may be a secret. Any other one is
    named by its type and no more: the message of an HTTP client, a parser or a handler of the
    application is text of somebody else, which may quote a URL as it is, and what such a text
    holds cannot be told for certain.

    An exception is one of easyssf if its type is and easyssf made it: where it was raised is
    the last frame of its traceback. An application can make an exception of easyssf as well, in
    a store or a token provider of its own for instance, and what it says there are its words; so
    is what an exception says that was never raised. The exceptions of the database stores count
    as somebody else's too, as they quote what the database said: a refused duplicate names the
    key, the poll endpoint of a transmitter for instance."""
    if error is None:
        return "unknown"
    kind = type(error)
    name = kind.__qualname__ if kind.__module__ == "builtins" else f"{kind.__module__}.{kind.__qualname__}"
    own = kind.__module__.startswith("easyssf.") and not kind.__module__.startswith("easyssf.core.sql")
    message = str(error)
    return message if own and message and _made_by_easyssf(error) else name


def _made_by_easyssf(error: BaseException) -> bool:
    traceback = error.__traceback__
    if traceback is None:
        return False
    while traceback.tb_next is not None:
        traceback = traceback.tb_next
    return str(traceback.tb_frame.f_globals.get("__name__", "")).startswith("easyssf.")


def is_loopback(url: str) -> bool:
    """Whether the host of the URL is a loopback address: ``localhost`` and its subdomains (RFC
    6761, section 6.3), or a loopback IP address (``127.0.0.0/8``, ``::1``). A host name that
    merely starts with ``127.``, such as ``127.attacker.example``, is not one: it resolves wherever
    its owner points it, so it does not earn the exemption from https. A receiver accepts an
    ``http`` issuer on a loopback address, and a transmitter may have one."""
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False
