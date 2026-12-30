"""AbstractJdbcSharedReceiversTests of the Java library: two instances of an application on one
database."""

from __future__ import annotations

import pytest
from easyssf.sqlalchemy import Stores
from sql_support import TestDatabase

from easyssf.core.subjects import complex_subject, iss_sub, opaque
from easyssf.receiver import (
    ConfigurationError,
    EventContext,
    Receiver,
    ReceiverConfig,
    default_receiver_config,
    for_event,
)
from easyssf.receiver.revocation import TokenClaims, is_revoked
from easyssf.testing import TestTransmitter

SECRET = "Bearer s3cr3t"


class Recorder:
    def __init__(self) -> None:
        self.count = 0

    async def handle(self, context: EventContext) -> None:
        self.count += 1


def config_for(issuer: str) -> ReceiverConfig:
    config = default_receiver_config()
    config.transmitter_issuer = issuer
    config.expected_audience = "https://receiver.example"
    config.push.expected_auth_header = SECRET
    config.data.initialize_schema = "always"
    return config


async def test_issuer_the_tables_cannot_keep_is_refused_when_the_receiver_starts(database: TestDatabase):
    transmitter = TestTransmitter(host="t" * 300 + ".example")
    config = config_for(transmitter.issuer)
    stores = Stores(database.engine, config)
    await stores.prepare_tables()
    receiver = Receiver(config, http_client=transmitter.client, **stores.receiver_arguments())
    with pytest.raises(ConfigurationError) as refused:
        await receiver.start()
    assert "cannot be kept in the table EASYSSF_PROCESSED_SET" in str(refused.value.failures)
    assert "t" * 300 not in str(refused.value.failures)
    assert not receiver.started


async def test_set_pushed_to_two_instances_is_handled_by_one_and_its_revocation_holds_for_both(
    database: TestDatabase,
):
    transmitter = TestTransmitter()
    config = config_for(transmitter.issuer)
    recorders = [Recorder(), Recorder()]
    receivers = []
    for recorder in recorders:
        stores = Stores(database.engine, config)
        await stores.prepare_tables()
        receivers.append(
            Receiver(
                config,
                http_client=transmitter.client,
                handlers=[for_event("CaepSessionRevoked", recorder)],
                **stores.receiver_arguments(),
            )
        )
    first, second = receivers
    async with first, second:
        subject = complex_subject(iss_sub(transmitter.issuer, "alice"), opaque("session-1"))
        encoded_set = transmitter.set("CaepSessionRevoked", subject)
        assert (await first.push_handler.handle(SECRET, encoded_set)).status == 202
        # delivered again, to the other instance: acknowledged and not handled
        assert (await second.push_handler.handle(SECRET, encoded_set)).status == 202
        assert [recorder.count for recorder in recorders] == [1, 0]
        # the session the first instance revoked is revoked for the requests of the second
        revoked = TokenClaims(issuer=transmitter.issuer, subject="alice", session_id="session-1")
        assert await is_revoked(second.token_revocation_store, revoked)
        other = TokenClaims(issuer=transmitter.issuer, subject="alice", session_id="other")
        assert not await is_revoked(second.token_revocation_store, other)
