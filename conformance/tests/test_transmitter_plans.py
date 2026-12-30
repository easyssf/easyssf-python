"""The four transmitter plans of the conformance suite against easyssf-transmitter, served over
https on the port of the system under test; the Ssf10Push/Poll and CaepInterop10Push/Poll
TransmitterConformanceTests of the Java library. Skipped unless EASYSSF_CONFORMANCE_TESTS=true: a
plan takes minutes and needs Docker."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime

import pytest
import uvicorn

from easyssf.conformance import (
    ACCESS_TOKEN,
    TRANSMITTER_CAEP_INTEROP_10_POLL,
    TRANSMITTER_CAEP_INTEROP_10_PUSH,
    TRANSMITTER_SSF10_POLL,
    TRANSMITTER_SSF10_PUSH,
    Suite,
    TransmitterPlanDefinition,
    TransmitterUnderTest,
    close_shared_suite,
    receiver_tls_files,
    run_transmitter_plan,
    shared_suite,
)

CONFORMANCE_TESTS = "EASYSSF_CONFORMANCE_TESTS"

pytestmark = [
    pytest.mark.skipif(
        os.environ.get(CONFORMANCE_TESTS) != "true",
        reason=f"Set {CONFORMANCE_TESTS}=true to run the conformance suite in Docker (minutes per plan)",
    ),
    pytest.mark.timeout(3600),
]

log = logging.getLogger("easyssf.conformance.tests")


@pytest.fixture(scope="module", autouse=True)
def suite_lifecycle() -> Iterator[None]:
    """Stops the shared suite once the plans of this module ran."""
    yield
    close_shared_suite()


def report(message: str) -> None:
    """Prints the progress of a plan with a timestamp (shown with ``pytest -s``) and logs it."""
    print(f"{datetime.now(tz=UTC).isoformat(timespec='seconds')} {message}", flush=True)
    log.info(message)


@contextlib.asynccontextmanager
async def transmitter_under_test() -> AsyncIterator[tuple[Suite, TransmitterUnderTest]]:
    """Starts the suite (once per process) and serves the transmitter under test on the port of
    the system under test, where the suite reaches it; the suite accepts any certificate."""
    suite = await shared_suite(log)
    client = suite.http_client()
    issuer = f"https://{suite.system_under_test_host}:{suite.settings.receiver_port}"
    transmitter = TransmitterUnderTest(issuer, client)
    certificate, key = receiver_tls_files()
    server = uvicorn.Server(
        uvicorn.Config(
            transmitter.asgi,
            host="0.0.0.0",
            port=suite.settings.receiver_port,
            ssl_certfile=str(certificate),
            ssl_keyfile=str(key),
            log_level="warning",
            lifespan="off",
            interface="asgi3",
        )
    )
    serving = asyncio.create_task(server.serve(), name="easyssf-conformance-transmitter")
    while not server.started:
        if serving.done():
            serving.result()
            raise RuntimeError("the transmitter under test did not start")
        await asyncio.sleep(0.05)
    try:
        yield suite, transmitter
    finally:
        await transmitter.stop()
        server.should_exit = True
        await serving
        await client.aclose()


async def run(plan: TransmitterPlanDefinition) -> None:
    async with transmitter_under_test() as (suite, transmitter):
        await run_transmitter_plan(
            suite,
            plan,
            transmitter.issuer,
            ACCESS_TOKEN,
            transmitter.before_module,
            accepted=transmitter.accepted,
            log=report,
        )


async def test_ssf10_poll_transmitter_plan():
    await run(TRANSMITTER_SSF10_POLL)


async def test_ssf10_push_transmitter_plan():
    await run(TRANSMITTER_SSF10_PUSH)


async def test_caep_interop_10_poll_transmitter_plan():
    await run(TRANSMITTER_CAEP_INTEROP_10_POLL)


async def test_caep_interop_10_push_transmitter_plan():
    await run(TRANSMITTER_CAEP_INTEROP_10_PUSH)
