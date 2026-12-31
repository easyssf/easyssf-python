"""The configured receiver: ``Receiver`` assembles the parts for every configured transmitter
from a :class:`~easyssf.receiver.config.ReceiverConfig`, as the Spring Boot auto-configuration,
the .NET ``AddSsfReceiver`` and the Rust ``SsfReceiver`` do; a port of ``receiver/receiver.go``
of the Go port.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from datetime import timedelta
from typing import Any, Final

import httpx

from easyssf.core import MEMBERS, DeliveryMethod, EventToken, SettingsError, StreamRequest, event_types
from easyssf.core.uris import for_message, reason_of

from .action import (
    LOG,
    LOGOUT_USER,
    REQUIRE_AUTHENTICATION,
    SESSION_ACTIONS,
    TERMINATE_SESSION,
    EventAction,
    EventActionHandler,
    LoggingEventAction,
    UnknownEventTypeError,
)
from .authorizer import (
    Authorizer,
    Authorizers,
    BearerToken,
    Endpoint,
    NoAuthorization,
    RetryOptions,
    StaticHeaders,
)
from .clientauth import (
    ClientAssertionCallable,
    ClientAssertionProvider,
    FileClientAssertionProvider,
    load_certificate,
    load_private_key,
)
from .config import (
    CLIENT_ASSERTION,
    CONFIGURATION_SECTION,
    DEFAULT_EVENT_ACTIONS,
    DEFAULT_TRANSMITTER_NAME,
    PRIVATE_KEY_JWT,
    PUSH_ENDPOINTS_PER_TRANSMITTER,
    PUSH_ENDPOINTS_SHARED,
    STREAM_MANAGEMENT_RECEIVER,
    TLS_CLIENT_AUTH,
    ReceiverConfig,
    TransmitterConfig,
)
from .dedup import InMemoryJtiDedupStore, JtiDedupStore, StorableIssuerChecker
from .errors import (
    Clock,
    ConfigurationError,
    EasyssfError,
    ErrorCode,
    RejectedError,
    TransmitterUnavailableError,
    system_clock,
)
from .event import EventContext, Handler, HandlerCallable
from .jwks import JWK_SET_ACCEPT, HttpJwkSetSource
from .metrics import Metrics, NoopMetrics
from .policy import MaxAgePolicy, SetPolicy
from .poll import InMemoryPollAckStore, PollAckStore, PollEndpoint, Poller, PollerOptions, fixed_poll_endpoint
from .processor import Processor, ProcessorOptions
from .push import PushEndpoint, PushHandler
from .revocation import (
    DEFAULT_SESSION_EVENT_TYPES,
    InMemoryTokenRevocationStore,
    TokenRevocationHandler,
    TokenRevocationStore,
)
from .session import (
    SessionTerminationHandler,
    SessionTerminator,
    SessionTerminatorCallable,
)
from .stream import ReceiverStream, StreamClient, StreamRegistrar, StreamVerification
from .transmitter import (
    ClientCredentialsTokenProvider,
    FixedToken,
    HealthStatus,
    MetadataResolver,
    NoToken,
    TokenProvider,
    Transmitter,
    TransmitterHealth,
    UriPolicy,
    UriPolicyError,
    default_client_credentials_options,
    get_json,
)
from .verifier import IssuerRoutingVerifier, JwtVerifier, Verifier, apply_policies, default_verifier_options

__all__ = [
    "Receiver",
    "ReceiverDisabledError",
    "ReceiverHealth",
    "TransmitterCustomizer",
]

_log: Final = logging.getLogger("easyssf.receiver")

TransmitterCustomizer = Callable[[Transmitter], None]
"""Replaces parts of a :class:`~easyssf.receiver.transmitter.Transmitter` before the receiver is
assembled, for example the ``keys`` of the one named ``okta``. Called for every transmitter, the
default one included; :attr:`~easyssf.receiver.transmitter.Transmitter.name` tells which."""


class ReceiverDisabledError(EasyssfError):
    """The receiver is switched off: ``easyssf.receiver.enabled`` is ``False``. The ``ErrDisabled``
    of the Go port."""

    def __init__(self) -> None:
        super().__init__(f"the SSF receiver is disabled ({CONFIGURATION_SECTION}.enabled = false)")


@dataclass(frozen=True, slots=True)
class ReceiverHealth:
    """The health of the receiver, see :meth:`Receiver.health`; :meth:`to_mapping` gives the
    JSON of a health endpoint."""

    status: HealthStatus
    """The worst status of the transmitters."""
    description: str
    """What the status means."""
    transmitters: tuple[TransmitterHealth, ...]
    """The health of every transmitter."""

    def to_mapping(self) -> dict[str, Any]:
        """The health as a JSON-ready mapping with the keys of the Go port."""
        return {
            "status": self.status.value,
            "description": self.description,
            "transmitters": [transmitter.to_mapping() for transmitter in self.transmitters],
        }


class Receiver:
    """Assembles the parts for every configured transmitter from a
    :class:`~easyssf.receiver.config.ReceiverConfig`: metadata resolution, JWK Set source,
    verifier, token provider, stream client, dedup store, processor with the handlers, the push
    handler, token revocation, session termination, and per transmitter the stream registrar and
    the poller. :meth:`start` runs the stream registration and polling in the background,
    :meth:`health` reports what the receiver knows.

    Nothing is started and the transmitter is not contacted by the constructor: call
    :meth:`start` for that, or use the receiver as an ``async with`` context. The push handler
    works at once.

    Args:
        config: the configuration, validated first; the event aliases it names are registered
            only after the whole configuration passed.
        handlers: the handlers of the application, called in order for every verified SET after
            the built-in revocation and session termination handlers; a
            :class:`~easyssf.receiver.event.Handler` or a sync or async callable each.
        http_client: the client the transmitters are called with; the ``TestTransmitter`` of
            ``easyssf.testing`` hands one out that answers in-process. A new ``httpx.AsyncClient``
            if ``None``. The timeout of ``easyssf.receiver.http`` applies per call, so that a
            long poll can wait longer than the other calls. The client is never changed: a
            configured ``user-agent`` is sent by a client of the receiver's own that sends
            through the given one.
        clock: replaces the system clock, for tests.
        metrics: records what the receiver does; nothing by default.
        dedup_store: replaces the in-memory dedup store, for example with the one of
            ``easyssf-receiver-sqlalchemy``, which is shared between instances.
        revocation_store: replaces the in-memory revocation store.
        poll_ack_store: replaces the in-memory store of the acknowledgements a poller owes.
        session_terminator: ends the server-side sessions of the application when a session event
            arrives, see :class:`~easyssf.receiver.session.SessionTerminationHandler` and
            ``easyssf.receiver.session-termination``; a
            :class:`~easyssf.receiver.session.SessionTerminator` or a sync or async callable that
            takes the subject and the issuers the transmitter is responsible for.
        client_assertion_provider: provides the JWT the receiver authenticates with at the token
            endpoint, for a transmitter with ``oauth2.client-authentication-method =
            client-assertion`` and no ``oauth2.client-assertion.file``; a
            :class:`~easyssf.receiver.clientauth.ClientAssertionProvider` or a sync or async
            callable.
        transmitter_customizers: replace parts of any transmitter before the receiver is
            assembled, see :data:`TransmitterCustomizer`.
        event_actions: the actions of the application that ``event-actions`` maps event types
            to by their name. One with the name of an action of the receiver
            (``terminate-session``, ``logout-user``, ``require-authentication``, ``log``)
            replaces it.
        policies: what the application demands of a verified SET, of every transmitter, asked
            after the policy of the configuration (``set-validation.max-age`` and
            ``event-max-age``). They are given to the verifier each transmitter has in the end,
            also one a customizer put in (:func:`~easyssf.receiver.verifier.apply_policies`).
        logger: where the receiver logs; ``easyssf.receiver`` by default.

    Raises:
        ReceiverDisabledError: if ``enabled`` is ``False``.
        ConfigurationError: if the configuration is invalid, with every failure, or if two
            transmitters have the same issuer after the customizers ran.
    """

    def __init__(
        self,
        config: ReceiverConfig,
        *,
        handlers: Sequence[Handler | HandlerCallable] = (),
        http_client: httpx.AsyncClient | None = None,
        clock: Clock | None = None,
        metrics: Metrics | None = None,
        dedup_store: JtiDedupStore | None = None,
        revocation_store: TokenRevocationStore | None = None,
        poll_ack_store: PollAckStore | None = None,
        session_terminator: SessionTerminator | SessionTerminatorCallable | None = None,
        client_assertion_provider: ClientAssertionProvider | ClientAssertionCallable | None = None,
        transmitter_customizers: Sequence[TransmitterCustomizer] = (),
        policies: Sequence[SetPolicy] = (),
        event_actions: Sequence[EventAction] = (),
        logger: logging.Logger | None = None,
    ) -> None:
        if not config.enabled:
            raise ReceiverDisabledError()
        config.validate()
        # the aliases take effect only now, after the whole configuration passed: validate itself
        # changes nothing
        try:
            config.settings.apply()
        except SettingsError as error:
            raise ConfigurationError(
                [f"{CONFIGURATION_SECTION}.{error.setting.value}.{error.name}: {error}"]
            ) from error
        self._config = config
        self._log = logger if logger is not None else _log
        self._clock: Clock = clock if clock is not None else system_clock
        self._metrics: Metrics = metrics if metrics is not None else NoopMetrics()
        # the clients the receiver made itself are its to close (aclose); a given one is the
        # caller's
        self._owned_clients: list[httpx.AsyncClient] = []
        if http_client is None:
            http_client = httpx.AsyncClient()
            self._owned_clients.append(http_client)
        self._client = http_client
        user_agent = config.http.user_agent.strip()
        if user_agent:
            self._client = _with_user_agent(self._client, user_agent)
            self._owned_clients.append(self._client)
        self._transmitters: list[Transmitter] = []
        self._by_issuer: dict[str, Transmitter] = {}
        self._started = False
        self._closed = False
        self._lifecycle = asyncio.Lock()
        self._assertions = client_assertion_provider

        self._dedup: JtiDedupStore | None = None
        if config.dedup.enabled:
            self._dedup = (
                dedup_store
                if dedup_store is not None
                else InMemoryJtiDedupStore(config.dedup.capacity, config.dedup.lease, self._clock)
            )
        self._revocations: TokenRevocationStore = (
            revocation_store
            if revocation_store is not None
            else InMemoryTokenRevocationStore(config.revocation.ttl, self._clock)
        )
        self._acks: PollAckStore = poll_ack_store if poll_ack_store is not None else InMemoryPollAckStore()

        # the issuer of a SET selects the transmitter that verifies it; the transmitters are built
        # after the processor, as their pollers need it, and before anything runs, so the routing
        # verifier is bound once they are
        self._routing = _LateBoundVerifier()
        claim_renewal: timedelta | None = None
        if config.dedup.enabled:
            # a handler may run longer than the lease: the claim is renewed meanwhile
            claim_renewal = config.dedup.lease / 3
        self._processor = Processor(
            self._routing,
            self._dedup,
            ProcessorOptions(
                metrics=self._metrics,
                logger=self._log,
                stream_verifications=self._stream_verification,
                understood_subject_members=_non_empty(config.understood_subject_members, MEMBERS),
                critical_subject_members=self._critical_subject_members,
                subject_issuers=self._subject_issuers,
                claim_renewal=claim_renewal,
            ),
        )
        if config.revocation.enabled:
            self._processor.add_handler(
                TokenRevocationHandler(
                    self._revocations,
                    _non_empty(config.revocation.session_event_types, DEFAULT_SESSION_EVENT_TYPES),
                    config.revocation.user_event_types,
                    self._log,
                )
            )
        self._add_event_action_handlers(config, session_terminator, event_actions)
        self._processor.add_handler(*handlers)

        all_transmitters = config.all_transmitters()
        verifiers: dict[str, Verifier] = {}
        for name in config.transmitter_names():
            transmitter = self._build_transmitter(name, all_transmitters[name])
            for customize in transmitter_customizers:
                customize(transmitter)
            if transmitter.issuer in self._by_issuer:
                raise ConfigurationError(
                    [f"{CONFIGURATION_SECTION}.transmitters: two transmitters have the issuer {transmitter.issuer}"]
                )
            if transmitter.verifier is None:
                raise ConfigurationError(
                    [f"{CONFIGURATION_SECTION}.transmitters: the transmitter {transmitter.name} has no verifier"]
                )
            # what the configuration and the application demand holds for the verifier the
            # transmitter has in the end, whoever made it
            transmitter.verifier = apply_policies(
                transmitter.verifier, [*self._max_age_policies(all_transmitters[name]), *policies]
            )
            self._transmitters.append(transmitter)
            self._by_issuer[transmitter.issuer] = transmitter
            verifiers[transmitter.issuer] = transmitter.verifier
        self._routing.verifier = IssuerRoutingVerifier(verifiers)

        # with one transmitter the header is checked before the SET is even parsed
        if len(self._transmitters) == 1:
            self._push = PushHandler(self._processor, self._transmitters[0].push_authorization_header)
        else:
            self._push = PushHandler.by_issuer(self._processor, self._push_authorization_header)

    def _describe(self, name: str, issuer: str) -> str:
        if name == DEFAULT_TRANSMITTER_NAME:
            return issuer
        return f"'{name}' ({issuer})"

    def _add_event_action_handlers(
        self,
        config: ReceiverConfig,
        session_terminator: SessionTerminator | SessionTerminatorCallable | None,
        event_actions: Sequence[EventAction],
    ) -> None:
        """Adds the handlers that do what ``event-actions`` maps the event types to: the one for
        the sessions, where the application gave a terminator, and the one for the actions of
        the application and ``log``."""
        try:
            by_event_type = config.resolved_event_actions()
        except UnknownEventTypeError as error:
            raise ConfigurationError([f"{CONFIGURATION_SECTION}.event-actions.{error.event_type}: {error}"]) from error
        by_name: dict[str, EventAction] = {}
        for action in event_actions:
            by_name.setdefault(action.name, action)
        known = sorted({*by_name, *SESSION_ACTIONS, LOG})
        by_name.setdefault(LOG, LoggingEventAction(self._log))

        def event_types_of(name: str) -> list[str]:
            # an action of the application under the name of one for sessions replaces it
            if name in by_name:
                return []
            return [event_type for event_type, action in by_event_type.items() if action == name]

        ends_sessions = config.session_termination.enabled and session_terminator is not None
        if ends_sessions:
            assert session_terminator is not None
            self._processor.add_handler(
                SessionTerminationHandler(
                    session_terminator,
                    event_types_of(TERMINATE_SESSION),
                    event_types_of(LOGOUT_USER),
                    self._log,
                    reauthentication_event_types=event_types_of(REQUIRE_AUTHENTICATION),
                )
            )
        mapped: dict[str, EventAction] = {}
        defaults = {event_types.resolve(event_type): name for event_type, name in DEFAULT_EVENT_ACTIONS.items()}
        for event_type, name in by_event_type.items():
            named = by_name.get(name)
            if named is not None:
                mapped[event_type] = named
            elif name not in known:
                raise ConfigurationError(
                    [
                        f"{CONFIGURATION_SECTION}.event-actions.{event_types.alias_of(event_type)}: There is no "
                        f"action '{name}'. Known are {', '.join(known)}; an application adds one with "
                        "Receiver(event_actions=...)"
                    ]
                )
            elif not ends_sessions and defaults.get(event_type) != name:
                # not for the defaults, which every application has: for what the configuration
                # says itself
                self._log.warning(
                    "%s.event-actions maps %s to '%s', which is an action for the sessions of an application that "
                    "gave the receiver a session terminator: there is none here, so the action is not applied. "
                    "What other handlers do with the event is not changed by this. Map it to 'log', to an action "
                    "of the application, or to 'ignore'",
                    CONFIGURATION_SECTION,
                    event_types.alias_of(event_type),
                    name,
                )
        if mapped:
            self._processor.add_handler(EventActionHandler(mapped))

    def _max_age_policies(self, config: TransmitterConfig) -> list[SetPolicy]:
        """The policy for the age of a SET the configuration of a transmitter asks for, none if
        it limits nothing. Made anew it is equal to the one made before, which is how a verifier
        is not given it twice."""
        validation = config.set_validation
        policy = MaxAgePolicy.of_names(
            validation.max_age if validation.max_age > timedelta(0) else None,
            validation.event_max_age,
            clock=self._clock,
        )
        return [] if policy.is_empty else [policy]

    def _build_transmitter(self, name: str, config: TransmitterConfig) -> Transmitter:
        """Builds every part of the transmitter from its configuration, as ``SsfTransmitterFactory``
        does in .NET and ``transmitter_builder`` in Rust."""
        try:
            return self._build(name, config)
        except ConfigurationError:
            raise
        except (UriPolicyError, ValueError) as error:
            raise ConfigurationError([f"transmitter {name}: {error}"]) from error

    def _build(self, name: str, config: TransmitterConfig) -> Transmitter:
        prefix = _prefix(name)
        issuer = config.transmitter_issuer.strip()
        described = self._describe(name, issuer)
        policy = UriPolicy(allow_insecure_http=config.allow_insecure_http)
        timeout = self._config.http.timeout
        max_response_size = self._config.http.max_response_size
        retry = RetryOptions.from_config(self._config.http.retry)
        # the configured headers go with every call, also those for metadata and keys that need no
        # token
        headers: Authorizer = StaticHeaders(config.headers) if config.headers else NoAuthorization()
        metadata = MetadataResolver(
            issuer,
            config.transmitter_metadata_url or None,
            self._client,
            policy,
            self._log,
            timeout=timeout,
            authorizer=headers,
            retry=retry,
            max_response_size=max_response_size,
        )
        self._log.info(
            "SSF transmitter: metadata is resolved from %s",
            [for_message(url) for url in metadata.metadata_urls],
            extra={"transmitter": described, "metadata_urls": [for_message(url) for url in metadata.metadata_urls]},
        )
        if config.allow_insecure_http:
            self._log.warning(
                "%sallow-insecure-http is on, the SSF transmitter is used without TLS. For development only",
                prefix,
                extra={"transmitter": described},
            )

        tokens = self._token_provider(prefix, config, timeout, max_response_size, policy)
        authorizer = Authorizers(headers, BearerToken(tokens))
        stream = ReceiverStream()
        stream_client = StreamClient(
            metadata,
            self._client,
            authorizer,
            retry=retry,
            timeout=timeout,
            max_response_size=max_response_size,
            policy=policy,
        )
        verification = StreamVerification(lambda: stream.stream_id, logger=self._log)
        transmitter = Transmitter(
            name=name,
            issuer=issuer,
            config=config,
            metadata=metadata,
            tokens=tokens,
            authorizer=authorizer,
            stream_client=stream_client,
            stream=stream,
            verification=verification,
            auto_start_polling=config.poll.auto_startup,
            push_authorization_header=config.push.expected_auth_header.strip(),
            subject_issuers=[issuer.strip() for issuer in config.subject_issuers if issuer.strip()],
        )

        # the keys: fetched like the metadata, with the configured headers but no token (the keys
        # are public), retried and redirected per the same configuration
        client = self._client

        async def fetch_keys(url: str) -> bytes:
            return await get_json(
                client,
                url,
                authorizer=headers,
                policy=policy,
                retry=retry,
                timeout=timeout,
                max_response_size=max_response_size,
                accept=JWK_SET_ACCEPT,
                endpoint=Endpoint.JWKS,
            )

        async def resolve_jwks_url() -> str:
            resolved = await metadata.resolve()
            if not resolved.jwks_uri:
                raise TransmitterUnavailableError(
                    None,
                    f"the SSF transmitter metadata of {issuer} has no jwks_uri, configure {prefix}transmitter-jwks-url",
                )
            return resolved.jwks_uri

        if config.transmitter_jwks_url:
            policy.check_endpoint(config.transmitter_jwks_url, "the JWK Set URL")
            transmitter.keys = HttpJwkSetSource(
                client, config.transmitter_jwks_url, clock=self._clock, timeout=timeout, fetch=fetch_keys
            )
        else:
            transmitter.keys = HttpJwkSetSource(
                client, resolve_jwks_url, clock=self._clock, timeout=timeout, fetch=fetch_keys
            )

        # the verifier: the audience is the configured one; without one, the audience of the stream
        # once it is registered, and SETs are left unverified (transmitter unavailable) until it is;
        # without a registered stream, any, which the validation allows only with
        # set-validation.allow-any-audience
        subject_compatibility = config.subject_compatibility
        assert subject_compatibility is not None  # validated
        verifier_options = replace(
            default_verifier_options(),
            clock=self._clock,
            logger=self._log,
            min_rsa_key_size=config.set_validation.min_rsa_key_size,
            require_type_header=config.set_validation.require_type_header,
            clock_skew=config.set_validation.clock_skew,
            subject_compatibility=subject_compatibility,
            accepted_algorithms=tuple(algorithm.strip() for algorithm in config.effective_accepted_algorithms),
        )
        audience = config.expected_audience.strip()
        if audience:
            verifier_options = replace(verifier_options, expected_audiences=(audience,))
        elif config.registers_stream:
            any_audience = config.set_validation.allow_any_audience

            def expected_audiences() -> Sequence[str]:
                if stream.configuration is None:
                    raise TransmitterUnavailableError(
                        None,
                        f"the stream at {described} is not registered yet, so the audience of SETs cannot be checked",
                    )
                stream_audience = stream.audience
                if not stream_audience and not any_audience:
                    raise RejectedError(
                        ErrorCode.INVALID_AUDIENCE,
                        f"The stream at {described} has no audience (aud), set {prefix}expected-audience or "
                        f"{prefix}set-validation.allow-any-audience",
                    )
                return stream_audience

            verifier_options = replace(verifier_options, expected_audiences_provider=expected_audiences)
        else:
            self._log.warning(
                "%sexpected-audience is not set, SETs that the transmitter issued for other receivers are accepted "
                "as well",
                prefix,
                extra={"transmitter": described},
            )
        verifier_options = replace(verifier_options, policies=tuple(self._max_age_policies(config)))
        transmitter.verifier = JwtVerifier(issuer, transmitter.keys, verifier_options)

        # the stream
        if config.registers_stream:
            if config.stream.management == STREAM_MANAGEMENT_RECEIVER:
                transmitter.registrar = StreamRegistrar.for_managed_stream(
                    stream_client,
                    stream,
                    _desired_stream(config),
                    delete_on_shutdown=config.stream.delete_on_shutdown,
                    logger=self._log,
                )
            else:
                transmitter.registrar = StreamRegistrar.for_existing_stream(
                    stream_client, stream, config.stream.id.strip(), logger=self._log
                )

        # the poller
        if config.delivery is DeliveryMethod.POLL:
            poller_options = replace(
                PollerOptions.from_config(config.poll),
                ack_store=self._acks,
                metrics=self._metrics,
                transmitter=issuer,
                timeout=timeout,
                max_response_size=max_response_size,
                policy=policy,
                clock=self._clock,
                logger=self._log,
            )
            endpoint: PollEndpoint
            if config.poll.endpoint_url:
                endpoint = fixed_poll_endpoint(config.poll.endpoint_url)
            else:
                endpoint = lambda: stream.poll_endpoint_url  # noqa: E731 - the Go port passes the method
            transmitter.poller = Poller(client, authorizer, endpoint, self._processor, poller_options)
        return transmitter

    def _token_provider(
        self, prefix: str, config: TransmitterConfig, timeout: timedelta, max_response_size: int, policy: UriPolicy
    ) -> TokenProvider:
        token = config.transmitter_access_token.strip()
        if token:
            return FixedToken(token)
        if not config.oauth2.token_uri:
            return NoToken()
        with_body = config.oauth2.authenticates_with_request_body
        options = replace(
            default_client_credentials_options(),
            policy=policy,
            scopes=tuple(config.oauth2.scopes),
            authenticate_with_request_body=bool(with_body),
            expiry_safety_window=config.oauth2.expiry_safety_window,
            additional_parameters=tuple(config.oauth2.additional_parameters.items()),
            timeout=timeout,
            max_response_size=max_response_size,
            clock=self._clock,
            logger=self._log,
        )
        token_uri = config.oauth2.token_uri
        client_id = config.oauth2.client_id.strip()
        method = config.oauth2.authentication_method
        if method == TLS_CLIENT_AUTH:
            # the certificate is the one of the HTTP client, http_client
            return ClientCredentialsTokenProvider.with_tls_client_authentication(
                self._client, token_uri, client_id, options
            )
        if method == CLIENT_ASSERTION:
            assertions = self._assertions
            file = config.oauth2.client_assertion.file.strip()
            if file:
                # the file may appear later, it is read with every token request
                assertions = FileClientAssertionProvider(file)
            if assertions is None:
                raise ConfigurationError(
                    [
                        f"{prefix}oauth2.client-assertion.file: The file with the client assertion or a "
                        "client_assertion_provider of the receiver is required for "
                        f"{prefix}oauth2.client-authentication-method = client-assertion"
                    ]
                )
            return ClientCredentialsTokenProvider.with_client_assertion(
                self._client, token_uri, client_id, assertions, options
            )
        if method == PRIVATE_KEY_JWT:
            jwt = config.oauth2.private_key_jwt
            try:
                # never the value in a message: it may be the key itself
                key = load_private_key(jwt.private_key, jwt.private_key_password or None)
            except (OSError, ValueError) as error:
                reason = error.strerror if isinstance(error, OSError) and error.strerror else str(error)
                raise ConfigurationError(
                    [f"{prefix}oauth2.private-key-jwt.private-key: The private key could not be read: {reason}"]
                ) from None
            certificate = None
            if jwt.certificate.strip():
                try:
                    certificate = load_certificate(jwt.certificate)
                except (OSError, ValueError) as error:
                    reason = error.strerror if isinstance(error, OSError) and error.strerror else str(error)
                    raise ConfigurationError(
                        [f"{prefix}oauth2.private-key-jwt.certificate: The certificate could not be read: {reason}"]
                    ) from None
            options = replace(
                options,
                client_assertion_algorithm=jwt.algorithm.strip(),
                client_assertion_audience=jwt.audience,
            )
            try:
                return ClientCredentialsTokenProvider.with_private_key_jwt(
                    self._client, token_uri, client_id, key, key_id=jwt.key_id, certificate=certificate, options=options
                )
            except ValueError as error:
                raise ConfigurationError([f"{prefix}oauth2.private-key-jwt: {error}"]) from error
        return ClientCredentialsTokenProvider(self._client, token_uri, client_id, config.oauth2.client_secret, options)

    def _critical_subject_members(self, issuer: str) -> Sequence[str]:
        transmitter = self._by_issuer.get(issuer)
        return transmitter.critical_subject_members if transmitter is not None else []

    def _subject_issuers(self, issuer: str) -> Sequence[str]:
        transmitter = self._by_issuer.get(issuer)
        return transmitter.subject_issuers if transmitter is not None else ()

    def _stream_verification(self, issuer: str) -> Callable[[EventContext], None] | None:
        transmitter = self._by_issuer.get(issuer)
        if transmitter is not None and transmitter.verification is not None:
            return transmitter.verification.check
        return None

    def _push_authorization_header(self, issuer: str) -> str:
        transmitter = self._by_issuer.get(issuer)
        return transmitter.push_authorization_header if transmitter is not None else ""

    # -- what the receiver holds -----------------------------------------------------------------------

    @property
    def config(self) -> ReceiverConfig:
        """The configuration the receiver was built from."""
        return self._config

    @property
    def http_client(self) -> httpx.AsyncClient:
        """The client the transmitters are called with: the given one, or the one of the receiver's
        own that sends through it with the configured ``user-agent``."""
        return self._client

    @property
    def transmitters(self) -> list[Transmitter]:
        """The configured transmitters, the default one first, then by name; a copy."""
        return list(self._transmitters)

    def transmitter(self, name: str) -> Transmitter | None:
        """The transmitter with the given name, ``None`` if there is none."""
        for transmitter in self._transmitters:
            if transmitter.name == name:
                return transmitter
        return None

    def transmitter_by_issuer(self, issuer: str) -> Transmitter | None:
        """The transmitter with the given issuer, ``None`` if there is none."""
        return self._by_issuer.get(issuer)

    def name_of(self, issuer: str) -> str:
        """The short name of a transmitter, for labels such as metric tags, where its issuer would
        be long: the name of the transmitter with the given issuer, or the issuer itself if no
        transmitter has it."""
        transmitter = self._by_issuer.get(issuer)
        return transmitter.name if transmitter is not None else issuer

    @property
    def processor(self) -> Processor:
        """The processor every SET goes through, for a framework without an adapter, or to process
        SETs received another way."""
        return self._processor

    @property
    def push_handler(self) -> PushHandler:
        """The push endpoint for all transmitters; mount it at :attr:`push_endpoint_path` with
        :func:`easyssf.receiver.asgi.push_app` or :func:`easyssf.receiver.wsgi.push_wsgi_app`. It
        is there whatever ``easyssf.receiver.push.endpoints`` says: :attr:`push_endpoints` are the
        endpoints that setting asks for."""
        return self._push

    def push_handler_for(self, name: str) -> PushEndpoint | None:
        """The push endpoint of the transmitter with the given name alone, ``None`` if there is no
        such transmitter or it does not deliver by push: it accepts only the SETs and the
        ``Authorization`` header of that transmitter, and checks the header before the body is
        read. :attr:`push_endpoints` has it at :attr:`push_endpoint_path` followed by the name."""
        transmitter = self.transmitter(name)
        if transmitter is None or transmitter.poller is not None:
            return None
        return self._push.for_transmitter(transmitter.issuer)

    @property
    def push_endpoints(self) -> dict[str, PushEndpoint]:
        """The push endpoints ``easyssf.receiver.push.endpoints`` asks for, by their path: with
        ``shared``, the default, the endpoint for all transmitters at :attr:`push_endpoint_path`;
        with ``per-transmitter``, an endpoint for every transmitter that delivers by push at
        :attr:`push_endpoint_path` followed by its name, ``/ssf/push/default`` and
        ``/ssf/push/<name>``; with ``both``, all of them. Serve them with
        :func:`easyssf.receiver.asgi.push_endpoints_app` or
        :func:`easyssf.receiver.wsgi.push_endpoints_wsgi_app`, which answer any other path with
        404, or mount each with the router of a framework.

        The endpoint of a transmitter checks the ``expected-auth-header`` of that transmitter
        before it reads the body, which the shared endpoint of a receiver with several
        transmitters cannot, and rejects a valid SET of another transmitter of the receiver with
        ``invalid_issuer``."""
        mode = self._config.push.push_endpoints
        shared = self._config.push.endpoint_path
        endpoints: dict[str, PushEndpoint] = {}
        if mode != PUSH_ENDPOINTS_PER_TRANSMITTER:
            endpoints[shared] = self._push
        if mode != PUSH_ENDPOINTS_SHARED:
            below = shared.rstrip("/") + "/"
            for transmitter in self._transmitters:
                endpoint = self.push_handler_for(transmitter.name)
                if endpoint is not None:
                    endpoints[below + transmitter.name] = endpoint
        return endpoints

    @property
    def push_endpoint_path(self) -> str:
        """Where :attr:`push_handler` should be mounted, ``easyssf.receiver.push.endpoint-path``."""
        return self._config.push.endpoint_path

    @property
    def token_revocation_store(self) -> TokenRevocationStore:
        """The store the session-revoked events fill. Give it to
        :class:`~easyssf.receiver.revocation.RevocationMiddleware`."""
        return self._revocations

    @property
    def jti_dedup_store(self) -> JtiDedupStore | None:
        """The de-duplication store, ``None`` if de-duplication is off."""
        return self._dedup

    @property
    def poll_ack_store(self) -> PollAckStore:
        """The store of the acknowledgements the pollers owe."""
        return self._acks

    @property
    def metrics(self) -> Metrics:
        """What the receiver records with."""
        return self._metrics

    @property
    def logger(self) -> logging.Logger:
        """Where the receiver logs."""
        return self._log

    @property
    def started(self) -> bool:
        """Whether :meth:`start` was called and :meth:`stop` was not."""
        return self._started

    @property
    def closed(self) -> bool:
        """Whether :meth:`aclose` was called: the receiver's own HTTP clients are closed and it
        cannot start again."""
        return self._closed

    # -- lifecycle ---------------------------------------------------------------------------------------

    async def start(self) -> None:
        """Registers the streams and starts polling in the background, for every transmitter
        configured for it; it returns at once. Calling it again while started has no effect;
        after :meth:`stop`, :meth:`start` starts the work again, after :meth:`aclose` it cannot.
        When a transmitter fails to start, the ones started before it are stopped again and the
        receiver is left as before the call, so that a later :meth:`start` tries again.

        Raises:
            RuntimeError: when the receiver was closed.
        """
        # one transition at a time: a stop that ran while the transmitters are being started
        # would stop the ones started so far and leave the others running in a stopped receiver
        async with self._lifecycle:
            await self._start()

    async def _require_storable_issuers(self) -> None:
        """Asks the stores that cannot keep every issuer about the issuer of every transmitter:
        better said when the receiver starts than with the first SET."""
        failures: list[str] = []
        stores: tuple[object, ...] = (self._dedup, self._acks)
        for store in stores:
            if not isinstance(store, StorableIssuerChecker):
                continue
            for transmitter in self._transmitters:
                try:
                    await store.require_storable_issuer(transmitter.issuer)
                except Exception as error:
                    # by its name: the message of a store does not quote the issuer either
                    failures.append(f"{CONFIGURATION_SECTION}, transmitter '{transmitter.name}': {error}")
        if failures:
            raise ConfigurationError(failures)

    async def _start(self) -> None:
        if self._closed:
            raise RuntimeError("The SSF receiver was closed, a closed receiver cannot start again")
        if self._started:
            return
        await self._require_storable_issuers()
        self._started = True
        names: list[str] = []
        try:
            for transmitter in self._transmitters:
                await transmitter.start()
                names.append(str(transmitter))
        except BaseException:
            # the transmitters started so far would keep running, unreachable for a stop, and the
            # next start would do nothing: roll back to the state before the call, the failed one
            # included, as its registrar may run although its poller did not start
            self._started = False
            for transmitter in reversed(self._transmitters[: len(names) + 1]):
                try:
                    await transmitter.stop()
                except Exception as error:  # the failure of the start is the one to raise
                    self._log.warning(
                        "Could not stop the transmitter %s after the receiver failed to start: %s",
                        transmitter,
                        reason_of(error),
                        extra={"transmitter": transmitter.issuer},
                    )
            raise
        self._log.info(
            "SSF receiver started with %d transmitter(s): %s",
            len(names),
            ", ".join(names),
            extra={"count": len(names), "transmitters": names},
        )

    async def stop(self) -> None:
        """Ends the background work: pollers send the acknowledgements they owe, registrars delete
        streams configured for it. Every transmitter is stopped even when one fails to; the first
        failure is raised afterwards."""
        async with self._lifecycle:
            await self._stop()

    async def _stop(self) -> None:
        if not self._started:
            return
        self._started = False
        failure: Exception | None = None
        for transmitter in self._transmitters:
            try:
                await transmitter.stop()
            except Exception as error:
                self._log.error(
                    "Could not stop the transmitter %s: %s",
                    transmitter,
                    reason_of(error),
                    extra={"transmitter": transmitter.issuer},
                )
                if failure is None:
                    failure = error
        if failure is not None:
            raise failure

    async def aclose(self) -> None:
        """Stops the receiver (:meth:`stop`) and closes the HTTP clients it made itself: the one
        of its own when no ``http_client`` was given, and the one that adds the configured
        ``user-agent``. A given client is the caller's and stays open. A closed receiver cannot
        start again; ``async with receiver:`` closes it on exit. Calling it again has no effect."""
        async with self._lifecycle:
            try:
                await self._stop()
            finally:
                if not self._closed:
                    self._closed = True
                    failure: Exception | None = None
                    for client in reversed(self._owned_clients):
                        try:
                            await client.aclose()
                        except Exception as error:  # every client is closed, the first failure is raised
                            self._log.error("Could not close the HTTP client of the receiver: %s", reason_of(error))
                            if failure is None:
                                failure = error
                    if failure is not None:
                        raise failure

    async def __aenter__(self) -> Receiver:
        await self.start()
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.aclose()

    async def health(self) -> ReceiverHealth:
        """The health of the receiver as of now, from what it already knows; no transmitter is
        called."""
        status = HealthStatus.HEALTHY
        transmitters: list[TransmitterHealth] = []
        for transmitter in self._transmitters:
            health = await transmitter.health()
            status = status.worse(health.status)
            transmitters.append(health)
        if status is HealthStatus.HEALTHY:
            description = "In contact with the SSF transmitter(s)"
        elif status is HealthStatus.UNHEALTHY:
            description = "An SSF transmitter cannot be polled or its stream cannot be used"
        else:
            description = "No contact with an SSF transmitter yet"
        return ReceiverHealth(status, description, tuple(transmitters))

    def __repr__(self) -> str:
        names = [str(transmitter) for transmitter in self._transmitters]
        return f"Receiver(transmitters={names!r}, started={self._started}, closed={self._closed})"


class _LateBoundVerifier:
    """A :class:`~easyssf.receiver.verifier.Verifier` that delegates to the
    :class:`~easyssf.receiver.verifier.IssuerRoutingVerifier` bound once the transmitters are
    built: the processor needs its verifier before the pollers, which need the processor, are
    built, and the routing verifier copies its mapping."""

    __slots__ = ("verifier",)

    def __init__(self) -> None:
        self.verifier: IssuerRoutingVerifier | None = None

    def knows_issuer(self, issuer: str) -> bool:
        return self.verifier is not None and self.verifier.knows_issuer(issuer)

    async def verify(self, encoded_set: str) -> EventToken:
        if self.verifier is None:
            raise TransmitterUnavailableError(None, "the SSF receiver is not assembled yet")
        return await self.verifier.verify(encoded_set)

    def __repr__(self) -> str:
        return repr(self.verifier)


def _desired_stream(config: TransmitterConfig) -> StreamRequest:
    """The stream the receiver wants at the transmitter, from its configuration."""
    events = config.stream.events_requested
    if config.delivery is DeliveryMethod.POLL:
        return StreamRequest.poll(events, config.stream.description)
    return StreamRequest.push(
        config.push.delivery_endpoint_url,  # validated
        config.push.expected_auth_header.strip(),
        events,
        config.stream.description,
    )


def _non_empty(values: Sequence[str], fallback: Sequence[str]) -> Sequence[str]:
    return values if values else fallback


def _prefix(name: str) -> str:
    if name == DEFAULT_TRANSMITTER_NAME:
        return CONFIGURATION_SECTION + "."
    return f"{CONFIGURATION_SECTION}.transmitters.{name}."


class _ThroughClient(httpx.AsyncBaseTransport):
    """A transport that sends every request through the client of the application, so that a
    client of the receiver's own adds to it without changing it: the copy of the client with a
    wrapping transport of the Go port. The application's mounts, hooks, authentication and
    transport apply; redirects are never followed here, the receiver follows them by hand."""

    def __init__(self, client: httpx.AsyncClient) -> None:
        self._client = client

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        return await self._client.send(request, stream=True, follow_redirects=False)


def _with_user_agent(client: httpx.AsyncClient, user_agent: str) -> httpx.AsyncClient:
    """A client that sends through ``client`` with the ``User-Agent`` header set to
    ``user_agent`` on every request that has none of its own."""
    return httpx.AsyncClient(transport=_ThroughClient(client), headers={"User-Agent": user_agent})
