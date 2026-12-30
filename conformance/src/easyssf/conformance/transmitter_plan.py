"""Runs a transmitter test plan of the OpenID conformance suite against a transmitter under test:
the suite plays the receiver, and every module of the plan is run in turn. The port of
``AbstractTransmitterConformanceTest`` and ``TransmitterConformancePlan`` of the Java library."""

from __future__ import annotations

import inspect
import json
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Final

from .api import PlanModule
from .plantest import MODULE_TIMEOUT
from .suite import Suite

__all__ = [
    "CAEP_INTEROP_MODULE",
    "POLL_ENDPOINT_PER_STREAM_MODULE",
    "TRANSMITTER_CAEP_INTEROP_10_POLL",
    "TRANSMITTER_CAEP_INTEROP_10_PUSH",
    "TRANSMITTER_PLANS",
    "TRANSMITTER_SSF10_POLL",
    "TRANSMITTER_SSF10_PUSH",
    "TransmitterPlanDefinition",
    "run_transmitter_plan",
]

CAEP_INTEROP_MODULE: Final = "openid-ssf-transmitter-stream-caep-interop"
"""The module of the CAEP Interoperability Profile that asks for a verification event and then
waits for somebody to trigger CAEP events at the transmitter; the suite calls nothing for that.
The transmitter under test has to send them by itself, for example when the verification request
arrives: one of each of session-revoked, credential-change and device-compliance-change its
streams deliver, with a subject in ``email`` or ``iss_sub`` format and a ``reason_admin``."""

POLL_ENDPOINT_PER_STREAM_MODULE: Final = "openid-ssf-transmitter-poll-endpoint-url-unique-per-stream"
"""The module that asks for a second stream: a transmitter that answers 409, as it has one stream
per receiver, makes the suite end it as skipped."""

_log: Final = logging.getLogger("easyssf.conformance.plan")


@dataclass(frozen=True, slots=True)
class TransmitterPlanDefinition:
    """A transmitter test plan of the suite, with the variant the tests create it with. All of
    them use a fixed access token (``ssf_auth_mode=static``) and find the transmitter metadata
    from the issuer (``ssf_server_metadata=discovery``)."""

    name: str
    """The name of the test plan in the suite."""
    delivery_mode: str
    """``push`` or ``poll``."""
    profile: str = ""
    """The ``ssf_profile`` of the variant; ``""`` for a plan that fixes the profile itself."""

    def variant(self) -> dict[str, str]:
        """The variant the plan is created with."""
        variant = {
            "ssf_delivery_mode": self.delivery_mode,
            "ssf_auth_mode": "static",
            "ssf_server_metadata": "discovery",
        }
        if self.profile:
            variant["ssf_profile"] = self.profile
        return variant

    def config(self, issuer: str, access_token: str) -> bytes:
        """The suite configuration of the plan for a transmitter under test."""
        alias = f"easyssf-transmitter-{self.name.removeprefix('openid-ssf-transmitter-')}-{self.delivery_mode}"
        return json.dumps(
            {
                "alias": alias,
                "description": f"transmitter under test: {self.name}, {self.delivery_mode} delivery",
                "ssf": {"transmitter": {"issuer": issuer, "access_token": access_token}},
            }
        ).encode()

    def __str__(self) -> str:
        """The name and the delivery mode."""
        return f"{self.name} ({self.delivery_mode})"


TRANSMITTER_SSF10_PUSH: Final = TransmitterPlanDefinition("openid-ssf-transmitter-test-plan", "push", "default")
"""The default transmitter plan with push delivery."""
TRANSMITTER_SSF10_POLL: Final = TransmitterPlanDefinition("openid-ssf-transmitter-test-plan", "poll", "default")
"""The default transmitter plan with poll delivery."""
TRANSMITTER_CAEP_INTEROP_10_PUSH: Final = TransmitterPlanDefinition("openid-ssf-transmitter-caep-test-plan", "push")
"""The CAEP interop transmitter plan with push delivery."""
TRANSMITTER_CAEP_INTEROP_10_POLL: Final = TransmitterPlanDefinition("openid-ssf-transmitter-caep-test-plan", "poll")
"""The CAEP interop transmitter plan with poll delivery."""
TRANSMITTER_PLANS: Final[tuple[TransmitterPlanDefinition, ...]] = (
    TRANSMITTER_SSF10_PUSH,
    TRANSMITTER_SSF10_POLL,
    TRANSMITTER_CAEP_INTEROP_10_PUSH,
    TRANSMITTER_CAEP_INTEROP_10_POLL,
)
"""The four plans."""

BeforeModule = Callable[[PlanModule], "Awaitable[None] | None"]
"""Called before every module: the place to give the transmitter under test a state without
streams, so that what one module leaves behind does not reach the next."""


async def run_transmitter_plan(
    suite: Suite,
    plan: TransmitterPlanDefinition,
    issuer: str,
    access_token: str,
    before_module: BeforeModule,
    *,
    accepted: Callable[[PlanModule], tuple[str, ...]] | None = None,
    log: Callable[[str], None] | None = None,
) -> None:
    """Runs a plan against the transmitter under test, which has to be reachable by the suite at
    ``issuer``, an https URL with the host :attr:`~.suite.Suite.system_under_test_host`, and
    authenticate the suite by the access token. The modules run one after another; the failures
    are collected and raised together at the end.

    Args:
        suite: the running suite.
        plan: the plan to run.
        issuer: the issuer of the transmitter as the suite reaches it.
        access_token: the bearer token the suite authenticates with at the transmitter.
        before_module: called before every module.
        accepted: what a module may end with, ``PASSED`` by default.
        log: where progress is reported; the ``easyssf.conformance.plan`` logger by default.

    Raises:
        AssertionError: with every module that did not end as accepted.
        SuiteApiError: if the suite could not be called.
    """
    report = log if log is not None else _log.info
    api = suite.api_client()
    try:
        created = await api.create_plan(plan.name, plan.variant(), plan.config(issuer, access_token))
        report(f"Created plan {plan.name} {plan.variant()} with {len(created.modules)} modules: {created.url}")
        failures: list[str] = []
        for module in created.modules:
            prepared = before_module(module)
            if inspect.isawaitable(prepared):
                await prepared
            module_id = await api.start_module(created, module)
            report(f"Module {module} {module_id} runs: {suite.base_url}/log-detail.html?log={module_id}")
            result = await api.await_result(created, module, module_id, MODULE_TIMEOUT)
            results = accepted(module) if accepted is not None else ("PASSED",)
            if not any(result.finished_with(expected) for expected in results):
                report(f"Full log of the failed module {module}:\n{json.dumps(list(result.logs), indent=2)}")
                failures.append(result.summary())
            else:
                report(f"Module {module} ended as accepted: {result.summary().splitlines()[0]}")
        if failures:
            raise AssertionError(
                f"{len(failures)} of {len(created.modules)} modules of plan {plan} failed:\n\n" + "\n\n".join(failures)
            )
    finally:
        await api.aclose()
