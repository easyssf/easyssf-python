"""SsfEventActionHandlerTests of the Java library, and the actions of the receiver."""

import logging

import pytest

from easyssf.core import Claims, DeliveryMethod, Event, EventToken, EventTypes
from easyssf.core.subjects import complex_subject, iss_sub, opaque
from easyssf.receiver import (
    LOG,
    EventAction,
    EventActionHandler,
    EventContext,
    LoggingEventAction,
    UnknownEventTypeError,
    handler_name,
    resolve_action_names,
)

IDP = "https://idp.example"


def context(events: Claims, sub_id: Claims | None = None) -> EventContext:
    claims: Claims = {"jti": "jti-1", "iss": IDP, "iat": 1700000000, "events": events}
    if sub_id is not None:
        claims["sub_id"] = sub_id
    token = EventToken.from_claims(claims)
    assert token is not None
    return EventContext(token, DeliveryMethod.PUSH)


def test_key_that_is_no_event_type_is_refused_and_named():
    with pytest.raises(UnknownEventTypeError, match="CaepSessionRevokd") as refused:
        resolve_action_names({"CaepSessionRevokd": "ignore"})
    assert refused.value.event_type == "CaepSessionRevokd"
    assert refused.value.action == "ignore"


def test_event_types_are_by_uri_and_actions_in_lower_case_with_hyphens():
    configured = {
        "CaepSessionRevoked": " LOGOUT_USER ",
        EventTypes.CAEP_CREDENTIAL_CHANGE: "Lock-Account",
        "RiscAccountDisabled": " ",
        "RiscAccountEnabled": "",
    }
    assert list(resolve_action_names(configured).items()) == [
        (EventTypes.CAEP_SESSION_REVOKED, "logout-user"),
        (EventTypes.CAEP_CREDENTIAL_CHANGE, "lock-account"),
    ]


def test_entry_in_another_case_goes_before_the_one_that_writes_the_alias_as_it_is():
    # as an environment variable has it, next to a default
    configured = {"caepsessionrevoked": "ignore", "CaepSessionRevoked": "terminate-session"}
    assert resolve_action_names(configured) == {EventTypes.CAEP_SESSION_REVOKED: "ignore"}
    # and the later one of two that are written alike
    uri_and_alias = {"CaepSessionRevoked": "terminate-session", EventTypes.CAEP_SESSION_REVOKED: "log"}
    assert resolve_action_names(uri_and_alias) == {EventTypes.CAEP_SESSION_REVOKED: "log"}


def test_event_type_keeps_the_place_of_its_first_entry_whichever_entry_says_what_it_does():
    configured = {
        "caepsessionrevoked": "ignore",
        "RiscAccountDisabled": "logout-user",
        "urn:example:custom": "log",
        "CaepSessionRevoked": "terminate-session",
    }
    assert list(resolve_action_names(configured).items()) == [
        (EventTypes.CAEP_SESSION_REVOKED, "ignore"),
        (EventTypes.RISC_ACCOUNT_DISABLED, "logout-user"),
        ("urn:example:custom", "log"),
    ]
    # and where the entry in another case comes later, as with a default before it
    default_first = {
        "CaepSessionRevoked": "terminate-session",
        "RiscAccountDisabled": "logout-user",
        "caepsessionrevoked": "ignore",
    }
    assert list(resolve_action_names(default_first).items()) == [
        (EventTypes.CAEP_SESSION_REVOKED, "ignore"),
        (EventTypes.RISC_ACCOUNT_DISABLED, "logout-user"),
    ]


class Recording:
    """An action of an application."""

    def __init__(self, name: str) -> None:
        self._name = name
        self.applied: list[str] = []

    @property
    def name(self) -> str:
        return self._name

    async def apply(self, event: Event, context: EventContext) -> None:
        self.applied.append(event.alias)


async def test_applies_to_every_event_the_action_its_type_is_mapped_to_and_leaves_the_others():
    lock, notify = Recording("lock-account"), Recording("notify")
    assert isinstance(lock, EventAction)
    handler = EventActionHandler({"CaepCredentialChange": lock, EventTypes.RISC_ACCOUNT_DISABLED: notify})
    await handler.handle(
        context(
            {
                EventTypes.CAEP_SESSION_REVOKED: {},
                EventTypes.RISC_ACCOUNT_DISABLED: {},
                EventTypes.CAEP_CREDENTIAL_CHANGE: {},
            }
        )
    )
    assert lock.applied == ["CaepCredentialChange"] and notify.applied == ["RiscAccountDisabled"]
    assert handler_name(handler) == "EventActionHandler(lock-account, notify)"
    assert set(handler.actions) == {EventTypes.CAEP_CREDENTIAL_CHANGE, EventTypes.RISC_ACCOUNT_DISABLED}


async def test_failure_of_an_action_is_the_failure_of_the_handler():
    class Failing:
        name = "fail"

        def apply(self, event: Event, context: EventContext) -> None:
            raise RuntimeError("the action is down")

    with pytest.raises(RuntimeError, match="down"):
        await EventActionHandler({"CaepSessionRevoked": Failing()}).handle(
            context({EventTypes.CAEP_SESSION_REVOKED: {}})
        )


async def test_logging_action_logs_the_event_with_its_subject(caplog: pytest.LogCaptureFixture):
    action = LoggingEventAction()
    assert action.name == LOG
    handler = EventActionHandler({"CaepSessionRevoked": action})
    with caplog.at_level(logging.INFO, logger="easyssf.receiver.action"):
        await handler.handle(
            context({EventTypes.CAEP_SESSION_REVOKED: {}}, complex_subject(iss_sub(IDP, "alice"), opaque("s1")))
        )
        await handler.handle(context({EventTypes.CAEP_SESSION_REVOKED: {}}, iss_sub(IDP, "alice")))
        await handler.handle(context({EventTypes.CAEP_SESSION_REVOKED: {}}))
    messages = [record.getMessage() for record in caplog.records]
    assert messages == [
        "CaepSessionRevoked event of SET jti-1 about session s1: logged by the action 'log'",
        "CaepSessionRevoked event of SET jti-1 about user alice: logged by the action 'log'",
        "CaepSessionRevoked event of SET jti-1 about no subject: logged by the action 'log'",
    ]


async def test_subclass_says_what_is_logged_of_a_subject(caplog: pytest.LogCaptureFixture):
    class Discreet(LoggingEventAction):
        def describe(self, subject):  # type: ignore[no-untyped-def]
            return "somebody"

    with caplog.at_level(logging.INFO, logger="easyssf.receiver.action"):
        Discreet().apply(*_first(context({EventTypes.CAEP_SESSION_REVOKED: {}}, iss_sub(IDP, "alice"))))
    assert "about somebody" in caplog.text and "alice" not in caplog.text


def _first(c: EventContext) -> tuple[Event, EventContext]:
    return c.events()[0], c
