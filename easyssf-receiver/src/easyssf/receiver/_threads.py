"""Worker threads of sync callables, and what becomes of them when the caller is cancelled."""

from __future__ import annotations

import asyncio
import contextvars
from collections.abc import Callable
from typing import Any, TypeVar

__all__ = ["abandoned_threads", "run_in_thread"]

T = TypeVar("T")

abandoned_threads: contextvars.ContextVar[list[asyncio.Future[Any]] | None] = contextvars.ContextVar(
    "easyssf_abandoned_threads", default=None
)
"""Where :func:`run_in_thread` leaves the work of a thread that outlived its caller: a thread
cannot be cancelled, so the callable goes on running after the task that waited for it was
cancelled. Whoever must know when it ended, the processor before it releases the claim of a SET,
sets a list here and waits for the futures in it."""


async def run_in_thread(func: Callable[..., T], /, *args: Any) -> T:
    """Runs the sync callable in a worker thread, as ``asyncio.to_thread`` does. When the caller
    is cancelled while the thread runs, the cancellation is raised at once and the work of the
    thread is added to :data:`abandoned_threads`, if a list was set."""
    work = asyncio.ensure_future(asyncio.to_thread(func, *args))
    try:
        return await asyncio.shield(work)
    except asyncio.CancelledError:
        if not work.done():
            # nobody awaits the result any more: retrieve the failure so that it is not logged
            # as never retrieved
            work.add_done_callback(_retrieve)
            abandoned = abandoned_threads.get()
            if abandoned is not None:
                abandoned.append(work)
        raise


def _retrieve(work: asyncio.Future[Any]) -> None:
    if not work.cancelled():
        work.exception()
