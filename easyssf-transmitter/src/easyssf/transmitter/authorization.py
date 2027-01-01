"""Who may operate a transmitter: the :data:`TransmitterAuthorizer` that is asked before whoever
operates a transmitter looks at its streams or its outbox or changes them, the
:class:`TransmitterOperation` it is asked about, and :func:`as_system` for what the application
does itself. The port of ``SsfTransmitterAuthorizer``, ``SsfTransmitterOperation`` and
``SsfAccessDeniedException`` of the Java proof of concept.

Not asked for what a receiver does with its own stream, which its
:class:`~easyssf.transmitter.auth.ReceiverAuthenticator` decides, nor for what a transmitter does
by itself, nor for the methods of :class:`~easyssf.transmitter.transmitter.Transmitter` an
application calls from its own code: it is asked by ``Transmitter.stream_administration`` and
``Transmitter.outbox_administration``, which are what an administration console is built on.
"""

from __future__ import annotations

import contextlib
import inspect
from collections.abc import Awaitable, Callable, Iterator
from contextvars import ContextVar
from dataclasses import dataclass
from enum import Enum
from typing import Final

__all__ = [
    "AccessDeniedError",
    "AuthorizationContext",
    "TransmitterAuthorizer",
    "TransmitterOperation",
    "allow_all",
    "as_system",
    "authorize",
]


class TransmitterOperation(Enum):
    """What whoever operates a transmitter does with it, as opposed to what a receiver does with
    its own stream: an action on a kind of thing, ``stream:delete``. The value is what a
    permission or a role of a framework is made of."""

    STREAM_READ = "stream:read"
    """Looking at streams: all of a transmitter, or one."""
    STREAM_STATUS = "stream:status"
    """Pausing, disabling or enabling a stream (SSF 1.0, section 8.1.2)."""
    STREAM_DELETE = "stream:delete"
    """Deleting a stream."""
    STREAM_VERIFY = "stream:verify"
    """Sending a verification event its receiver did not ask for (SSF 1.0, section 8.1.4.1)."""
    STREAM_EXPIRE = "stream:expire"
    """Pausing, disabling or deleting the streams whose receiver was not seen for the inactivity
    timeout, ahead of the transmitter doing so by itself."""
    OUTBOX_READ = "outbox:read"
    """Looking at the outbox: counts, and entries."""
    OUTBOX_RETRY = "outbox:retry"
    """Queueing entries anew that were given up or delivered."""
    OUTBOX_DELETE = "outbox:delete"
    """Removing entries of the outbox for good."""

    @property
    def resource(self) -> str:
        """The kind of thing the operation is about: ``stream`` or ``outbox``."""
        return self.value.partition(":")[0]

    @property
    def action(self) -> str:
        """What is done with it: ``read``, ``delete``, ..."""
        return self.value.partition(":")[2]

    @property
    def is_read(self) -> bool:
        """Whether the operation changes nothing."""
        return self.action == "read"


@dataclass(frozen=True, slots=True)
class AuthorizationContext:
    """What an operation is done to. A member is ``None`` where the operation is about more than
    one of its kind: looking at all streams of a transmitter names no receiver and no stream."""

    issuer: str
    """The issuer of the transmitter, which is the tenant where an application has several."""
    receiver: str | None = None
    """The name of the receiver the stream or the entry belongs to."""
    stream_id: str | None = None
    """The identifier of the stream."""


class AccessDeniedError(Exception):
    """Whoever calls may not do an operation on a transmitter, as its
    :data:`TransmitterAuthorizer` says."""

    def __init__(self, operation: TransmitterOperation, message: str = "") -> None:
        super().__init__(message or f"{operation.value} is not allowed")
        self.operation = operation
        """The operation that was refused."""


TransmitterAuthorizer = Callable[[TransmitterOperation, AuthorizationContext], "Awaitable[None] | None"]
"""Says whether whoever calls may do an operation on a transmitter: it returns if the caller may,
and raises :class:`AccessDeniedError` if not, or what the framework of the application raises
instead, so that a request is answered as for every other check of the application, with 401 for
a caller that is not known and 403 for one that is not allowed. It may be a coroutine function.

The caller is not handed over, as the application knows who calls: an authorizer reads it from
where its framework keeps it, a context variable the middleware of the application sets for
instance, and maps the operation to what the framework checks (``operation.value``).

Everything is allowed by default (:func:`allow_all`): an application that calls the
administration from its own code only needs no check."""


def allow_all(operation: TransmitterOperation, context: AuthorizationContext) -> None:
    """A :data:`TransmitterAuthorizer` that allows everything."""


_SYSTEM: Final[ContextVar[int]] = ContextVar("easyssf_transmitter_system_caller", default=0)


@contextlib.contextmanager
def as_system() -> Iterator[None]:
    """Runs what is inside the ``with`` block as the application itself and not for a caller: a
    job that tidies up, a listener of the application. No authorizer is asked there.

    It holds for the task it is entered in and, as context variables are copied, for the tasks
    that are started inside the block; it does not reach a task that was started before."""
    token = _SYSTEM.set(_SYSTEM.get() + 1)
    try:
        yield
    finally:
        _SYSTEM.reset(token)


async def authorize(
    authorizer: TransmitterAuthorizer, operation: TransmitterOperation, context: AuthorizationContext
) -> None:
    """Asks an authorizer unless the caller is the application itself (:func:`as_system`): what
    the administration of a transmitter calls before it does or returns anything.

    Raises:
        AccessDeniedError: the caller may not, or whatever else the authorizer raises.
    """
    if _SYSTEM.get() > 0:
        return
    allowed = authorizer(operation, context)
    if inspect.isawaitable(allowed):
        await allowed
