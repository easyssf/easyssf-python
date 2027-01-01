"""What the application says about who gets which event: the subject as a receiver knows it, the
payload a receiver gets, the filter of the streams, the subjects that stand for another, and the
largest SET. The tests of ``SsfSubjectMapperTests``, ``SsfStreamEventFilterTests`` and
``SsfMaxSetSizeTests`` of the Java proof of concept."""

from typing import Any

import pytest
from transmitter_support import ISSUER, OTHER_TOKEN, TOKEN, Fixture, new_fixture

from easyssf.core import Claims, EventTypes, caep
from easyssf.core.subjects import complex_members, complex_subject, email, iss_sub, opaque, uri
from easyssf.testing.keys import claims_of
from easyssf.transmitter import (
    DEFAULT_MAX_SET_SIZE,
    DEFAULT_SUBJECTS_NONE,
    MappingContext,
    ReceiverRegistration,
    Stream,
    TransmitterSettings,
    any_subject_matcher,
    chain_event_mappers,
    matching_subjects,
    subject_mapper,
    uri_origin_matcher,
)

USER = iss_sub(ISSUER, "user-1")
ADMIN = iss_sub(ISSUER, "admin-1")


def event(payload: dict[str, Any] | None = None) -> caep.Event:
    made = caep.Event.of("CaepSessionRevoked", payload or {})
    assert made is not None
    return made


def _pairwise(context: MappingContext, subject: Claims) -> Claims | None:
    """Every receiver has an identifier of its own for a user; a stranger has none."""
    if context.receiver == "reader":
        return None
    return iss_sub(ISSUER, f"{context.client_id or context.receiver}~{subject['sub']}")


def _own(context: MappingContext, subject: Claims) -> Claims | None:
    prefix = f"{context.client_id or context.receiver}~"
    sub = str(subject.get("sub", ""))
    return iss_sub(ISSUER, sub.removeprefix(prefix)) if sub.startswith(prefix) else None


def _actor(context: MappingContext, payload: Claims) -> Claims | None:
    if "secret" in payload and context.receiver == "other":
        return None
    if not isinstance(payload.get("actor"), dict):
        return payload
    return {**payload, "actor": context.to_receiver(payload["actor"])}


def mapped_fixture(**settings: Any) -> Fixture:
    return new_fixture(
        transmitter={"subject_mapper": subject_mapper(_pairwise, _own), "event_mapper": _actor}, **settings
    )


async def sets_of(fixture: Fixture, stream_id: str, token: str = TOKEN) -> list[Claims]:
    return [claims_of(encoded) for encoded in (await fixture.poll(stream_id, token=token))["sets"].values()]


def event_of(claims: Claims) -> Claims:
    return next(iter(claims["events"].values()))  # type: ignore[no-any-return]


# who gets nothing


async def test_receiver_that_is_not_to_hear_of_a_subject_gets_no_set():
    fixture = mapped_fixture()
    # the reader may not create a stream: the stream of a stranger is made by hand
    await fixture.transmitter.create_stream("reader", {"delivery": {"method": "urn:ietf:rfc:8936"}})
    assert (await fixture.transmitter.publish(event(), USER)).queued == ()


async def test_receiver_the_event_mapper_leaves_out_gets_no_set():
    fixture = mapped_fixture()
    acme = await fixture.poll_stream()
    await fixture.poll_stream(token=OTHER_TOKEN)
    assert len((await fixture.transmitter.publish(event({"secret": "x"}), USER)).queued) == 1
    assert [claims["sub_id"]["sub"] for claims in await sets_of(fixture, acme)] == ["receiver~user-1"]


async def test_subject_a_receiver_names_that_is_none_of_its_own_is_not_found():
    fixture = mapped_fixture(default_subjects=DEFAULT_SUBJECTS_NONE)
    acme = await fixture.poll_stream()
    await fixture.poll_stream(token=OTHER_TOKEN)
    # an identifier of another receiver, or a made up one, is none of its subjects
    for sub in ("other~user-1", "user-1"):
        body = {"stream_id": acme, "subject": iss_sub(ISSUER, sub)}
        answer = await fixture.json("POST", "/subjects/add", body, status=404)
        assert "no such subject" in answer["description"]
    assert (await fixture.transmitter.publish(event(), USER)).queued == ()


# who gets what


async def test_every_receiver_gets_the_subject_as_it_knows_it():
    fixture = mapped_fixture()
    acme = await fixture.poll_stream()
    globex = await fixture.poll_stream(token=OTHER_TOKEN)
    payload = {"actor": ADMIN, "reason": "policy"}
    assert len((await fixture.transmitter.publish(event(payload), USER)).queued) == 2
    # two receivers, two identifiers for the one user, and never the application's own
    first, second = (await sets_of(fixture, acme))[0], (await sets_of(fixture, globex, OTHER_TOKEN))[0]
    assert [first["sub_id"]["sub"], second["sub_id"]["sub"]] == ["receiver~user-1", "other~user-1"]
    # the same mapping as for sub_id, and nothing else of the payload changed
    assert [event_of(first)["actor"]["sub"], event_of(second)["actor"]["sub"]] == ["receiver~admin-1", "other~admin-1"]
    assert event_of(first)["reason"] == "policy"
    # what the application published is as it was
    assert payload["actor"] == ADMIN


async def test_event_without_payload_reaches_the_event_mapper_as_an_empty_one():
    seen: list[Claims] = []

    def remember(context: MappingContext, payload: Claims) -> Claims | None:
        seen.append(payload)
        return payload

    fixture = new_fixture(transmitter={"event_mapper": remember})
    stream_id = await fixture.poll_stream()
    assert len((await fixture.transmitter.publish(event(), USER)).queued) == 1
    assert seen == [{}]
    assert event_of((await sets_of(fixture, stream_id))[0]) == {}


async def test_receiver_that_is_a_client_gets_the_identifier_of_its_client():
    # an identity provider with pairwise identifiers: the receiver is one of its clients and
    # finds in a SET the sub of its ID tokens
    fixture = mapped_fixture(
        default_subjects=DEFAULT_SUBJECTS_NONE,
        registrations=[ReceiverRegistration("receiver", client_id="acme-client")],
    )
    stream_id = await fixture.poll_stream()
    body = {"stream_id": stream_id, "subject": iss_sub(ISSUER, "acme-client~user-1")}
    await fixture.json("POST", "/subjects/add", body)
    assert len((await fixture.transmitter.publish(event({"actor": ADMIN}), USER)).queued) == 1
    claims = (await sets_of(fixture, stream_id))[0]
    assert claims["sub_id"]["sub"] == "acme-client~user-1"
    assert event_of(claims)["actor"]["sub"] == "acme-client~admin-1"


async def test_subject_a_receiver_names_is_the_one_the_application_publishes():
    # streams get the events of the subjects their receiver added, and of no other
    fixture = mapped_fixture(default_subjects=DEFAULT_SUBJECTS_NONE)
    acme = await fixture.poll_stream()
    await fixture.poll_stream(token=OTHER_TOKEN)
    assert (await fixture.transmitter.publish(event(), USER)).queued == ()
    # acme adds the user by the identifier it has for it
    named = {"stream_id": acme, "subject": iss_sub(ISSUER, "receiver~user-1")}
    await fixture.json("POST", "/subjects/add", named)
    assert len((await fixture.transmitter.publish(event(), USER)).queued) == 1
    assert [claims["sub_id"]["sub"] for claims in await sets_of(fixture, acme)] == ["receiver~user-1"]
    await fixture.json("POST", "/subjects/remove", named, status=204)
    assert (await fixture.transmitter.publish(event(), USER)).queued == ()


async def test_events_about_a_stream_itself_keep_the_stream_as_their_subject():
    fixture = mapped_fixture()
    stream_id = await fixture.poll_stream()
    await fixture.json("POST", "/verify", {"stream_id": stream_id, "state": "state"}, status=204)
    claims = (await sets_of(fixture, stream_id))[0]
    assert claims["sub_id"] == {"format": "opaque", "id": stream_id}
    assert EventTypes.SSF_STREAM_VERIFICATION in claims["events"]


def test_event_mappers_are_asked_one_after_another_until_one_keeps_the_event_back():
    seen: list[Claims] = []

    def first(context: MappingContext, payload: Claims) -> Claims | None:
        return None if "drop" in payload else {"first": True}

    def second(context: MappingContext, payload: Claims) -> Claims | None:
        seen.append(payload)
        return {**payload, "second": True}

    both = chain_event_mappers(first, second)
    context: Any = None
    # the second gets what the first made of the payload
    assert both(context, {"x": 1}) == {"first": True, "second": True}
    assert seen == [{"first": True}]
    # and is not asked for an event the first keeps from the receiver
    assert both(context, {"drop": True}) is None
    assert len(seen) == 1


# the filter of the streams


async def test_stream_does_not_get_what_the_filter_refuses_although_its_receiver_registered_the_subject():
    asked: list[tuple[str, str]] = []

    def only_receiver(stream: Stream, event_type: str, subject: Claims) -> bool:
        asked.append((stream.receiver, event_type))
        return stream.receiver == "receiver"

    fixture = new_fixture(transmitter={"event_filter": only_receiver}, default_subjects=DEFAULT_SUBJECTS_NONE)
    acme = await fixture.poll_stream()
    globex = await fixture.poll_stream(token=OTHER_TOKEN)
    await fixture.json("POST", "/subjects/add", {"stream_id": globex, "subject": USER}, token=OTHER_TOKEN)
    # the filter is asked only for a stream that would get the event
    assert (await fixture.transmitter.publish(event(), USER)).queued == ()
    assert asked == [("other", EventTypes.CAEP_SESSION_REVOKED)]
    await fixture.json("POST", "/subjects/add", {"stream_id": acme, "subject": USER})
    assert [stream for stream, _ in (await fixture.transmitter.publish(event(), USER)).queued] == [acme]


# the subjects that stand for another


def test_members_of_a_complex_subject_match_alone_and_together():
    session, tenant = opaque("s1"), opaque("t1")
    subject = complex_members({"user": USER, "session": session, "tenant": tenant})
    matching = matching_subjects(subject)
    assert matching[0] == subject
    for registered in (USER, session, tenant, complex_subject(USER, session), complex_members({"tenant": tenant})):
        assert registered in matching
    assert complex_members({"user": ADMIN}) not in matching
    assert matching_subjects(USER) == [USER]


async def test_stream_that_added_some_members_of_a_complex_subject_gets_its_events():
    fixture = new_fixture(default_subjects=DEFAULT_SUBJECTS_NONE)
    stream_id = await fixture.poll_stream()
    registered = complex_members({"user": USER, "tenant": opaque("t1")})
    await fixture.json("POST", "/subjects/add", {"stream_id": stream_id, "subject": registered})
    full = complex_members({"user": USER, "session": opaque("s1"), "tenant": opaque("t1")})
    assert len((await fixture.transmitter.publish(event(), full)).queued) == 1
    # a registration with a member the event does not have matches nothing of it
    assert (await fixture.transmitter.publish(event(), complex_subject(USER, opaque("s1")))).queued == ()


def test_origin_of_a_uri_stands_for_what_is_under_it_and_for_nothing_else():
    workload = uri("wimse://trust.example.com/workload/payment")
    assert list(uri_origin_matcher(workload)) == [uri("wimse://trust.example.com"), uri("wimse://trust.example.com/")]
    for subject in (
        uri("wimse://trust.example.com"),
        uri("wimse://trust.example.com/"),
        uri("urn:example:thing"),
        uri("not a uri"),
        email("user@example.com"),
        complex_members({"user": workload}),
    ):
        assert list(uri_origin_matcher(subject)) == []
    both = any_subject_matcher(uri_origin_matcher, lambda subject: [opaque("everything")])
    assert list(both(workload)) == [*uri_origin_matcher(workload), opaque("everything")]


async def test_stream_that_added_what_stands_for_a_subject_gets_its_events():
    fixture = new_fixture(transmitter={"subject_matcher": uri_origin_matcher}, default_subjects=DEFAULT_SUBJECTS_NONE)
    stream_id = await fixture.poll_stream()
    await fixture.json("POST", "/subjects/add", {"stream_id": stream_id, "subject": uri("wimse://trust.example.com")})
    assert len((await fixture.transmitter.publish(event(), uri("wimse://trust.example.com/workload/a"))).queued) == 1
    assert (await fixture.transmitter.publish(event(), uri("wimse://other.example.com/workload/a"))).queued == ()


# the largest SET


async def test_event_that_makes_a_larger_set_than_allowed_is_refused_and_nothing_is_queued(fixture: Fixture):
    stream_id = await fixture.poll_stream()
    with pytest.raises(ValueError, match=f"max_set_size.*|{DEFAULT_MAX_SET_SIZE}") as refused:
        await fixture.transmitter.publish(event({"reason_admin": {"en": "x" * DEFAULT_MAX_SET_SIZE}}), USER)
    assert "max_set_size" in str(refused.value) and str(DEFAULT_MAX_SET_SIZE) in str(refused.value)
    assert await fixture.transmitter.outbox.of_stream(ISSUER, stream_id) == []
    assert len((await fixture.transmitter.publish(event({"reason_admin": {"en": "x" * 1024}}), USER)).queued) == 1


async def test_larger_set_is_made_where_the_settings_allow_it(backend: str):
    if backend in ("mysql", "mariadb"):
        pytest.skip("the TEXT column of the outbox holds 65,535 bytes there")
    fixture = new_fixture(max_set_size=256 * 1024)
    await fixture.poll_stream()
    large = event({"reason_admin": {"en": "x" * DEFAULT_MAX_SET_SIZE}})
    assert len((await fixture.transmitter.publish(large, USER)).queued) == 1


def test_size_that_is_not_positive_is_refused_and_the_default_is_what_the_outbox_holds_on_every_database():
    with pytest.raises(ValueError, match="max_set_size"):
        TransmitterSettings(ISSUER, max_set_size=0)
    # TEXT of MySQL and MariaDB: 65,535 bytes
    assert TransmitterSettings(ISSUER).max_set_size == 65_535
