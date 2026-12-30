"""What both sides ask of a URL before they call it or publish it."""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

__all__ = ["is_loopback"]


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
