"""Where a transmitter keeps the secrets it is handed, away from where it keeps its streams: the
:class:`SecretStore` protocol and :class:`PlainSecretStore`, the default that keeps nothing. The
port of ``SsfSecretStore`` of the Java proof of concept.

The one secret there is so far is the ``authorization_header`` a receiver wants on the pushes to
its stream (RFC 8935, section 2): a credential the transmitter has to send again and again, so it
cannot keep a hash of it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

__all__ = ["PlainSecretStore", "SecretContext", "SecretStore"]


@dataclass(frozen=True, slots=True)
class SecretContext:
    """What a secret belongs to."""

    issuer: str
    """The issuer of the transmitter."""
    receiver: str
    """The name of the receiver of the stream."""
    stream_id: str
    """The identifier of the stream."""

    def __post_init__(self) -> None:
        for name in ("issuer", "receiver", "stream_id"):
            if not getattr(self, name):
                raise ValueError(f"{name} must not be empty")


class SecretStore(Protocol):
    """Keeps the secrets of a transmitter. A stream is stored with what :meth:`store` returns in
    the place of the secret, a reference: the path of the secret in a vault, for example. The
    secret itself is asked for with :meth:`resolve` right before a push, and for nothing else: a
    receiver that reads its stream is not shown the header.

    It is called while a stream is created, changed or deleted and by the drainer that pushes.
    What it raises from :meth:`store` refuses the request of the receiver, from :meth:`resolve`
    has the push tried again later, and from :meth:`delete` is logged.
    """

    async def store(self, context: SecretContext, secret: str) -> str:
        """Puts a secret away and returns what is kept with the stream in its place, which must
        not be empty; the same reference as before if the secret of a stream is written to the
        same place again."""
        ...

    async def resolve(self, context: SecretContext, reference: str) -> str | None:
        """The secret for what :meth:`store` returned; ``None`` or empty if it is gone, and the
        SET is not pushed without it then."""
        ...

    async def delete(self, context: SecretContext, reference: str) -> None:
        """The secret is not needed any more: its stream was deleted, or got another one under
        another reference."""
        ...


class PlainSecretStore:
    """A store that keeps nothing: a secret is its own reference and stays with the stream, in
    clear text."""

    async def store(self, context: SecretContext, secret: str) -> str:
        """The secret itself."""
        return secret

    async def resolve(self, context: SecretContext, reference: str) -> str | None:
        """The reference, which is the secret."""
        return reference

    async def delete(self, context: SecretContext, reference: str) -> None:
        """Nothing: the secret went with the stream."""
