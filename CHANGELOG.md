# Changelog

All notable changes to this project are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the version follows the Java library.

## [Unreleased]

### Security

- **A transmitter may put a token into the URL of its poll endpoint, and that URL was written
  into logs and error messages.** The message of a failed poll had the whole URL, and with it the
  log and `Poller.last_poll_error`, which a health check may show. The same held for a failed
  stream management request, a response that is too large, the JWK Set, a redirect and an
  endpoint the `UriPolicy` refuses. A URL the transmitter provides is not named any more: such
  a failure is said by what failed ("Poll request failed with status 503", "POST at the
  configuration endpoint of the transmitter failed"). A URL of the configuration of the
  application, the issuer and the token endpoint, is named by scheme, host, port and path, with
  a note that the rest is left out (`easyssf.core.uris.for_message`).
- **Text of somebody else is not quoted in what is stored, shown or logged.** The message of an
  HTTP client, a parser, a store or a handler may quote a URL as it is, and what such a text
  holds cannot be told for certain. Where a message is made of an exception, an exception
  easyssf raised says it in its own words and any other is named by its type
  (`easyssf.core.uris.reason_of`): `TransmitterUnavailableError`, `StreamError`, `PollError`,
  `HandlingError` and `StoreError` name their cause that way, and so do the last error of a
  poller and of a stream registrar. A handler that fails is logged by the type of what it
  raised, without its traceback; the exception stays the cause of the `HandlingError`. Of an
  error response of a transmitter the error code is taken if it is one that is known
  (`easyssf.core.known_error_code`), and not the description; the issuer a transmitter returns
  for a stream or claims in its metadata is not quoted. The experimental transmitter does the
  same: what is kept with an entry of the outbox for a failed push is the status and a known
  error code or the type of what the HTTP client or a pusher raised, a reported `setErrs` entry
  keeps its code only, and the text of an `EndpointRequest` shows neither its query nor its
  headers.
- **User information in a URL is refused**: in the issuer of a transmitter, in every endpoint a
  transmitter provides, and in the endpoint of a delivery a `StreamRequest` is built or parsed
  with. Nothing of SSF logs in with a password in a URL. `StreamRequest.from_claims`, which a
  transmitter reads the streams it keeps with, reads such an endpoint as one that is not named.
- `InMemoryJtiDedupStore` told two SETs of two transmitters apart by the issuer and the `jti`
  joined with `::`, which is the same text for the issuer `https://a` with the `jti` `b::c` and
  the issuer `https://a::b` with the `jti` `c`: with both as transmitters of one receiver the
  second SET was skipped as a duplicate and acknowledged without its handlers running. The store
  keeps the two apart now. `EventToken.idempotency_key` is unchanged and says what it cannot
  tell apart; a handler that takes SETs of several transmitters whose issuers it does not choose
  keys by `issuer` and `jti`.
- `StreamConfiguration.satisfies` compares the `authorization_header` of a push delivery in
  constant time, as the push endpoint does with the header of a request, and so does
  `has_desired_authorization_header`. The receiver asks it whether the stream a transmitter
  returned is the one it wants, with the header it expects. Found in the JavaScript port.

### Breaking changes

- **What a receiver asks of a stream is a type of its own, `StreamRequest`.** Until now
  `StreamConfiguration` was both the request of a receiver and the answer of a transmitter. For
  code that manages streams:
  - `StreamConfiguration.push(...)` and `poll(...)` are now `StreamRequest.push(...)` and
    `poll(...)`, with the same arguments. `StreamRegistrar.for_managed_stream`,
    `StreamClient.create_stream` and `replace_stream` take a `StreamRequest`.
  - `StreamClient.update_stream(stream_id, changes)` takes a `StreamRequest` as well:
    `StreamRequest(description="...")` in place of `{"description": "..."}`.
  - The `events_requested` and `description` of a request are `None` when the request does not
    say them, which is not the same as empty: an update leaves such a member as it is.

  Code written for 0.9.0 keeps working for one release, with a `DeprecationWarning`:
  `StreamConfiguration.push(...)` and `poll(...)`, `create_stream` and `replace_stream` with a
  `StreamConfiguration`, `update_stream` with a mapping and `for_managed_stream` with a
  `StreamConfiguration` are removed in 0.11.0. A `StreamConfiguration` given that way is sent with
  all its members as they are, as until now, and so does the registrar when it creates the stream;
  when it updates one, it sends the `delivery` member as it is given, the events and the
  description. `has_desired_events`, `has_desired_delivery`, `has_desired_authorization_header`
  and `changes_for` compare two configurations as before; the registrar itself now asks
  `StreamConfiguration.satisfies`.

  A member a transmitter defines for itself is said with `StreamRequest(properties={...})` or
  `request.with_property(name, value)`, and an option of the delivery with
  `StreamDelivery.with_property(name, value)`. They are sent as they are with a create, an update
  and a replace; `additional_properties` returns them. What a peer sent is read without them.
  `StreamConfiguration.satisfies` compares them, numbers as JSON numbers, so the registrar
  updates a stream whose transmitter has another value, or returns none, for one that is asked
  for. A property whose value is `None` is one that is not there, of a stream and of a delivery
  alike: SSF gives JSON `null` no meaning, and `with_property(name, None)` takes a member out.
- `repr(StreamConfiguration(...))` shows the stream, issuer, audience, delivery and delivered
  events and no longer all claims: the `Authorization` header of a push delivery was among them.

### Added

- **`easyssf-receiver-sqlalchemy`** (`easyssf.sqlalchemy`) keeps the state of the receiver in the
  database of the application, shared by all its instances: `SqlJtiDedupStore`,
  `SqlTokenRevocationStore` and `SqlPollAckStore` on SQLAlchemy 2, with a sync or an async engine,
  in the three tables of easyssf for Java (`EASYSSF_PROCESSED_SET`, `EASYSSF_REVOCATION`,
  `EASYSSF_POLL_ACK`), so that applications of the Java, Go, .NET, Rust and Python libraries can
  share one database. `Stores(engine, config)` builds them from `data`, `dedup` and `revocation`
  of the configuration, `prepare_tables()` creates and migrates the tables or only checks them,
  per `data.initialize-schema`, and `cleanup()` purges expired rows every
  `data.cleanup-interval`. The schema has versions: numbered migrations are applied once each and
  noted in `EASYSSF_SCHEMA_VERSION`, and of several instances that start together one applies a
  migration while the others wait. The scripts ship with the package, copies of the Java ones,
  for an application with a migration tool of its own. A table that takes two identifiers for
  one, as the default collations of MySQL and MariaDB do, is refused with the statements to run;
  the second migration gives the tables a binary collation there. An issuer longer than the
  column is refused when the receiver starts, and the id of a session or subject a column cannot
  keep is kept as its SHA-256, as Java does. Tested on SQLite, PostgreSQL, MySQL and MariaDB by
  the database tests. Oracle Database and Microsoft SQL Server have tables of their own
  (`schema-oracle.sql`, `schema-sqlserver.sql`, a variant of the baseline migration each) and are
  tested on a database somebody started, as running them takes accepting a license. On SQL
  Server an identifier is kept with `|` behind it, which the stores add and take off: it is what
  makes two identifiers that differ in trailing spaces two.
  Of two instances that record a revocation of the same session or subject at the same moment
  the most recent is kept, for the longer of their two times: the store goes through update and
  insert again when another instance got in between, ten times at most, and a revocation that
  changes nothing counts as recorded whatever rows the driver counts.
- `easyssf.core.sql`, behind the extra `easyssf-core[sql]`, is the database code a receiver and a
  transmitter share, the port of `org.easyssf.core.jdbc`: `Operations` runs plain SQL on an
  engine of SQLAlchemy, `Migrator` applies numbered migrations by component, `key` makes the key
  of a row as `SsfJdbcKeys` does, and `Database` names the databases the stores know.
- `StorableIssuerChecker` in `easyssf.receiver`: a dedup or poll acknowledgement store that
  cannot keep every issuer is asked about the issuer of every transmitter when the receiver
  starts, and the start fails with a `ConfigurationError` that does not quote the issuer.
- `SetPolicy` (`easyssf.receiver.policy`) is what a receiver demands of a SET beyond what makes it
  a valid SET of its transmitter, by event type, event family or transmitter. A `JwtVerifier`
  asks its policies (`VerifierOptions.policies`, `add_policy`, `remove_policy`, `policies`) about
  every SET once its signature and claims are verified, in order, sync or async, and a SET one of
  them refuses is answered like one that is not valid, with the error code of the policy.
  `with_policies` puts policies around a verifier of another kind (`PolicyVerifier`).
- `MaxAgePolicy` is the policy for the age of a SET (`iat`): for all events, by family, by what
  the URIs of the event types of an application start with, and by event type, in that order of
  precedence from the last to the first; of several events in a SET the shortest age holds and no
  clock skew is added. `MaxAgePolicy.of_names` reads the names a configuration has, an alias
  whatever its case is, and refuses a name that is no event type, family or start of URIs, so
  that a limit is never one for nothing; what URIs start with begins with a scheme, so `foo/` is
  refused as well, also as a key of `by_namespace` and by `ReceiverConfig.validate`. The receiver
  makes it of
  `set-validation.max-age` and `set-validation.event-max-age.<event, namespace or family>`, also
  per transmitter. Nothing is refused by default: RFC 8417 does not limit the age of a SET, and a
  transmitter delivers one again with the `iat` it had.
- `Receiver(policies=...)` takes the policies of the application. They and the policy of the
  configuration are given to the verifier each transmitter has in the end, also one a
  `transmitter_customizer` put in (`apply_policies`): a `JwtVerifier` is given each policy it does
  not have yet, any other verifier is wrapped, and no verifier loses a policy by it. Two
  `MaxAgePolicy` with the same limits and clock are equal, which is how the policy of a
  configuration is not added a second time.
- **Families of event types can be registered.** `EventFamily` in `easyssf.core` names the event
  types of a specification, or of an application, by what their URIs begin with: `SSF`, `CAEP`,
  `RISC` and `SCIM` are its constants, and `EventFamily.register(name, namespace)` adds one, which
  is then found like the others (`of(uri)`, `named(name)`, `event_types.family_of`) and named
  where a configuration names a family (`set-validation.event-max-age.<name>`). That is how the
  event types of a profile that is still a draft are named together, the Workload Identity Shared
  Events profile (OpenID WISE) for instance, whose namespace may still change and which easyssf
  therefore has no constant for: `EventFamily.register("wise",
  "https://schemas.openid.net/secevent/wise/event-type/")`, with `register_alias` for the event
  types an application uses. A name or a namespace that another family has is refused, of two
  namespaces of which one begins with the other the longer one is the family of an event type,
  and a name is a family or an alias of an event type and never both, whatever its case: a family
  called `caepsessionrevoked` would otherwise take the age limit of `CaepSessionRevoked`.
  `EventFamily` is a class and no enumeration; `EventFamily.values()` lists the families.
  A family names its event types with `register_event_types("workload-disabled", ...)`, each by
  what follows the namespace in its URI. Each gets the alias the event types of the
  specifications have, the name of the family and its own in Pascal case (`WiseWorkloadDisabled`,
  see `alias_of`), so no URI is written twice; a name that makes no URI (`broken%zz`) is refused
  and nothing is registered for it. And the name of a family stands for all its event types
  where several are listed: the event types a stream asks for
  (`StreamRequest(events_requested=["wise"])`, `stream.events-requested`) and, on the
  transmitter, the ones it supports and a receiver may get. `event_types.resolve_all` does that;
  `caep` is every CAEP event type easyssf has a constant for, and a family without event types
  known by name is refused there. What a peer sends is not read that way:
  `StreamRequest.parse`, `from_claims` and the new `StreamRequest.as_sent` keep a name as it is.
  In the configuration: `event-families.<name>.namespace` and `.event-types`, or the namespace
  alone as `event-families.<name>`.
- `GenericEvent.builder(event_type)` builds an event of a type easyssf has no model of, member by
  member, with a method for each of the members CAEP 1.0, section 2 has for all its events and
  other profiles take over: `event_timestamp(datetime)`, which is written in seconds,
  `initiating_entity`, and `reason_admin` and `reason_user` by language. A reason added to a
  dict the caller gave leaves that dict as it is; `caep.PayloadBuilder` changed it and does not
  any more.
- `Settings` in `easyssf.core` is what an application settles once for all of easyssf in it, for
  its receiver and its transmitter alike: so far `event_families` (a namespace, or
  `EventFamilySettings(namespace, event_types)`) and `event_aliases`.
  `Settings(...).apply()` registers the families, then the aliases, and a `SettingsError` names
  the setting and the entry that was refused (`setting`, `name`, `value`); `check()` says what
  would be refused without registering anything. `ReceiverConfig.settings` is the one of a
  configuration, which the receiver applies when it is built. `event-families` and
  `event-aliases` stay keys of the receiver's configuration here, where Java has them at
  `easyssf.*` above its two starters: this port has no configuration of its own above the
  receiver's.
- In `easyssf.core.event_types`, `family_of(alias_or_uri)`, `of_family(family)` and
  `deliverable()`, the event types a stream can deliver, in the order of their specifications.
- `event_types.resolve_name` finds the event type a configuration names: a URI, an alias, or an
  alias in another case if exactly one alias is written that way, as an environment variable has
  it, and `None` for a name that is no event type.
- `easyssf.receiver.event-actions` maps an event type to what it does. To the local sessions of
  an application that gave the receiver a session terminator: `terminate-session`, `logout-user`
  or `require-authentication`. In any application, one that is a resource server only as well:
  `log` (`LoggingEventAction`), `ignore`, or the name of an action of the application, an
  `EventAction` given as `Receiver(event_actions=...)`. An action for sessions is not applied
  where there is no terminator; the receiver warns of such an entry at the start, unless it is
  one of the two defaults. Other handlers see the event whatever it is mapped to. The keys are
  read with `event_types.resolve_name`, so a key in another case, as an environment variable has
  it, takes a default away, and a key that is no event type fails the start, as an action nobody
  has does. `require-authentication` takes the login out of a session and keeps the session, for
  a terminator that has `require_authentication` (`SessionReauthenticator`); one that has not
  ends the session. It replaces the two lists `session-termination.session-event-types` and
  `user-event-types`, which are deprecated, still work, and are removed in 0.11.0: a list that is
  set replaces the events mapped to its action. `EventAction`, `EventActionHandler` and
  `resolve_action_names` (`easyssf.receiver.action`) are there for an integration of its own, and
  `SessionTerminationHandler` takes `reauthentication_event_types` and `logged_event_types`.
- `Event` in `easyssf.core` is what the events of all families have in common: `event_type`,
  `alias`, `payload` and `initiator`, the `initiating_entity` as `InitiatingEntity`. `caep.Event`,
  `risc.Event` and `scim.Event` satisfy it, and there are two new ones: `StreamEvent` for the
  verification and the stream updated event, and `GenericEvent` for event types easyssf has no
  model of. `events_of(token)` gives the events of a SET as the types of their families.
- `EventContext.events()` gives the events of a SET that way, `events(caep.Event)` those of one
  class, and `for_events(kind, handler)` makes a handler that is called with each event of a
  class and the context of its SET (`TypedEventHandler`).
- `StreamRequest`, `StreamDelivery` and `StreamConfiguration.of` in `easyssf.core`, for both sides
  of the stream management API (SSF 1.0, section 8.1.1): a receiver builds a request, a
  transmitter reads one strictly with `StreamRequest.parse`, which names the member it refuses
  (`StreamRequestError.member`), and completes it to a configuration with
  `StreamConfiguration.of`. `StreamConfiguration` gained `delivery`, `request`,
  `min_verification_interval`, `inactivity_timeout`, `satisfies(request)` and
  `mismatch_of_transmitter_supplied(claims)`.
- `StreamState`, the three values of a stream status in SSF 1.0, section 8.1.2, and on
  `StreamStatus` the accessors `state`, `is_enabled`, `is_paused` and `is_disabled`, with
  `from_claims` and `claims`. `status` stays text, so that a status that is none of the three can
  still be read; `state` is `None` for it.
- `Profile` in `easyssf.core` names the version of the protocol two sides speak: `SSF_1_0`, and
  `SSE_CAEP` for the drafts before it, which Apple Business Manager still uses.
  `DeliveryMethod.legacy_uri` and `from_uri` know the names the drafts had for push and poll, and
  `StreamDelivery.is_push`, `is_poll` and `delivery_method` recognise them: a stream configuration
  with a legacy name was neither push nor poll before.
- `SpecVersion` in `easyssf.core` names the versions of the specification, `SSF_1_0` and the
  implementer's drafts `1_0-ID1` to `1_0-ID3`, and `TransmitterMetadata.version` reads the
  `spec_version` of a transmitter as one of them: the first draft if it names none (SSF 1.0,
  section 7.1), `None` for a version easyssf does not know.
- `private_key_jwt` for an authorization server that finds the key of the client by its
  certificate, Microsoft Entra ID for instance: with
  `ClientCredentialsTokenProvider.with_private_key_jwt(..., certificate=...)` the client assertion
  names the certificate in its `x5t#S256` header, the SHA-256 thumbprint of its DER encoding (RFC
  7515, section 4.1.8), next to the `kid` if one is set. A certificate that is not the one of the
  private key is refused. In the configuration: `oauth2.private-key-jwt.certificate`, the
  certificate in PEM format as a location or as content (`load_certificate`); with
  `algorithm: PS256` that is what Entra documents for its certificate credentials. Entra looks for
  the thumbprint and not for a `kid`, so `private-key-jwt` could not work there before. Not yet
  tried against an Entra tenant.
- `TestTransmitter.require_private_key_jwt` takes certificates and test identities
  (`new_tls_identity`) next to keys and then authenticates a client like such a server: the
  assertion has to name one of the certificates in `x5t#S256` and to be signed with its key, a
  `kid` does not find a certificate. `easyssf.testing.certificate_jwk` makes the JWK of one.
- `TransmitterMetadata.of(issuer, ...)` writes the metadata of a transmitter: an argument for each
  member of SSF 1.0, section 7.1, and `claims` for any other. `TransmitterMetadata.parse(claims)`
  reads what a transmitter published and refuses a document without an issuer, the lenient
  `from_claims` answers `None` for it.
- `EventToken.parse(claims)` reads a SET from its claims and says which of `iss`, `jti`, `iat` or
  the events it lacks, where `from_claims` answers `None`. It verifies nothing.
- `easyssf.core.uris.is_loopback`: the loopback check of the receiver's `UriPolicy`, which still
  has it, for a transmitter as well.
- **A minimal transmitter, not published.** The package
  [`easyssf-transmitter`](easyssf-transmitter) (`easyssf.transmitter`) is a proof of concept, the
  port of the one of the Java library on the same terms: transmitter metadata for an issuer with
  and without a path, stream management read with the strict parser of the core, receivers
  authenticated with a fixed token or a JWT access token (RFC 9068) with read or manage access,
  and signed SETs delivered through an outbox by push (RFC 8935) and poll (RFC 8936), with
  retries and backoff, `Retry-After`, idempotency keys and transaction ids; everything in memory.
  It exists to use the types of `easyssf-core` from the producing side before 1.0 and to test
  the receiver against something real. It is built and tested with the project and not released
  to PyPI (`Private :: Do Not Upload`, in no release job); nothing published depends on it or
  changes. A `ReceiverRegistration` limits and describes one receiver: its events, delivery
  methods, push endpoints, audience, access, the status a new stream has and its verification
  interval. A stream can get a verification event when it was created
  (`verify_stream_after_creation`), and one whose receiver stays away for `inactivity_timeout` is
  paused, disabled or deleted. It passes the transmitter plans of the OpenID conformance suite,
  in which the suite plays the receiver (`conformance/tests/test_transmitter_plans.py`).
  [`examples-transmitter/fastapi/transmitter`](examples-transmitter/fastapi/transmitter) is an
  application on FastAPI that is a transmitter and nothing else. A push endpoint whose path names another
  place than it looks like, with a dot segment or a backslash, is refused, and a failed push is
  tried nine times within about 31 hours. Its stores are protocols with coroutines (`StreamStore`,
  `SubjectStore`, `OutboxStore`, `ReceiverRegistrationStore`), so `publish`, `set_status`, `poll`
  and the stream management of a `Transmitter` are awaited. `easyssf.transmitter.sql`
  (`easyssf-transmitter[sql]`) keeps all four in a database, in the tables of
  `easyssf-transmitter-jdbc` with its migration scripts: streams and what waits for them survive
  a restart, and several nodes deliver from one outbox, each claiming a SET before it pushes it. The metadata and the JWK Set may be read from a page of
  another origin (CORS, `cors_enabled`), the endpoints that need a token never. A push endpoint pattern, of a registration and of
  `insecure_push_endpoint_urls`, is an exact URL, a URL without a query followed by `*`, or a
  scheme followed by `://*`, and is checked when it is configured; scheme, host and port are
  always the ones of the pattern.
- **What the transmitter still lacked of the Java proof of concept.** A `SubjectMapper` says how
  each receiver knows a subject (pairwise identifiers, or no SET at all), in the `sub_id` of its
  SETs and in the subjects it adds and removes; an `EventMapper` says what the payload is for a
  receiver, a `StreamEventFilter` whether a stream gets an event at all, and a `SubjectMatcher`
  which subjects stand for another (`uri_origin_matcher`). A registration with some of the
  members of a complex subject matches an event that has them (SSF 1.0, section 8.1.3.1).
  `TransmitterMetrics` is told what a transmitter does and `TransmitterObservations` lets a
  tracer follow an event from its publication to its push, with the trace context kept in the
  outbox and sent to a receiver whose registration says so (`trace_propagation`). `SigningKeys`
  signs with one key and publishes others, so that a key changes while its SETs are on their way
  (`rotate`, `retire`, `of_jwk_set`). `Transmitter.outbox_administration` counts and lists the
  entries of the outbox, queues anew what was given up or delivered, and removes entries. The
  legacy profile of the drafts before SSF 1.0 (`Profile.SSE_CAEP`, for Apple Business Manager
  and Apple School Manager): `TransmitterSettings(profiles=...)` publishes the metadata at
  `/.well-known/sse-configuration`, and a receiver registered with that profile names the
  delivery methods as the drafts did and gets SETs without `sub_id` and `txn`, with the subject
  in the event. The streams of a transmitter are changed under a `TransmitterLock`,
  `SqlTransmitterLock` in the table `EASYSSF_LOCK` among the nodes of one database, so that a
  receiver that asks two nodes at once gets one stream. `TransmitterSettings.max_set_size`
  refuses an event whose SET is larger than the outbox holds on every database (65,535 bytes).
- **The transmitter accepts a token that is bound to its holder from that holder only.**
  `JwtAccessTokenAuthenticator` took an access token that names its holder in `cnf` as a bearer
  token; such a token is now accepted from that holder only: with the certificate of the TLS
  handshake it is bound to (RFC 8705, `EndpointRequest.client_certificate`), or with the `DPoP`
  scheme and a proof of the key it is bound to (RFC 9449, `DpopProofVerifier`), and not at all
  where it is bound in a way that cannot be checked. It takes a token of the client itself only
  (`client_credentials_only`, the `sub` is the client), and reads the client from `client_id`
  or `azp`. `IntrospectionAuthenticator` with `HttpTokenIntrospector` asks an authorization
  server about every token (RFC 7662), opaque ones included.
- **Who may operate the transmitter is asked of an authorizer.** `Transmitter(authorizer=...)`
  takes a function of a `TransmitterOperation` (`stream:delete`, `outbox:retry`, ...) and an
  `AuthorizationContext`, which `Transmitter.outbox_administration` and the new
  `Transmitter.stream_administration` ask before they do or return anything;
  `AccessDeniedError`, and `as_system()` for what the application does itself. Everything is
  allowed by default. `StreamAdministration` is the streams as an operator sees them: all of
  them, `update_status`, `delete_stream`, `send_verification`, `expire_inactive_streams`;
  `Transmitter.remove_stream` deletes a stream as the application decides.
- `Transmitter(secret_store=...)` takes a `SecretStore` that keeps the `Authorization` header a
  receiver wants on its pushes away from the streams, in a vault for instance: a stream is kept
  with a reference, and the header is asked for right before a push. A SET is not pushed
  without it. `PlainSecretStore`, the default, keeps it with the stream as before.
- `examples-transmitter/fastapi/wise-transmitter`: a trust domain authority on FastAPI that
  publishes the events of the OpenID WISE profile (draft), the port of Java's
  `example-wise-transmitter`.
- Two streams of one receiver of the transmitter (`stream_per_delivery_method`) share the event
  types as in Java: a stream that is deleted leaves its event types to the other, and a stream
  that asks for an event type anew takes it from the other. Until now the other stream kept
  what it delivered when it was created. `Transmitter.set_status` leaves a stream alone that
  has the status already, and sends no stream updated event then.
- The transmitter hands a SET that waits to be pushed for a stream that is polled by now over to
  the poll and no longer gives it up as orphaned: the stream was changed while the SET was being
  queued, so that the change did not see it. A hand-over that fails costs no attempt to push.
  A push that is under way when its stream becomes a polled one is finished first, and its SET
  is not delivered a second time by a poll: a change of a stream leaves an entry a node holds
  to that node (`OutboxStore.change_delivery`, a new method of the protocol), and a poll gets
  no SET that waits to be pushed. If that push fails, the SET is handed over at once and no
  attempt is counted. `OutboxStore.claim` takes an entry only while it is delivered the way it
  was read.
- `easyssf.core.unicode` tells whether text or a parsed JSON value is Unicode (`is_well_formed`,
  `is_unicode`) and makes a text storable (`storable`). `TestTransmitter.sign_set` and the
  signing helpers of `easyssf.testing` take the claims as JSON text as well and sign it as it
  is, for a SET no JSON writer produces.

### Changed

- `Signer` of `easyssf.core.signing` refuses a key that says it is for something else than
  signing: a `use` other than `sig` (RFC 7517, section 4.2) or `key_ops` without `sign`
  (section 4.3). The key it publishes says `verify` where the key that signs says `sign`, as a
  receiver that goes by `key_ops`, Web Crypto for instance, does not verify with a key that
  says `sign`.
- The client assertion of `private_key_jwt` has the claim `nbf`, the time it was issued at, next
  to the `typ` header `JWT` it already had. Both are optional in RFC 7523 and listed by Microsoft
  Entra ID. An authorization server that validates `nbf` and whose clock is behind the receiver's
  by more than it tolerates refuses the assertion as not yet valid, where it took it before.
- An event that logs the user out (`logout-user`, `CaepCredentialChange` by default) and names a
  session ends that session by itself, and then the sessions of the user if it names one: until
  now the session stayed open where the event named no user, or where the terminator did not find
  the user in it. A `SessionTerminator` is called twice for such an event. An event type of both
  lists of a `SessionTerminationHandler` is handled as a user event, once.
- A SET that holds text that is not Unicode, an escaped surrogate without its pair such as
  `"\uD800"` (RFC 8259, section 8.2), in its header or anywhere in its claims, is rejected as
  `invalid_request`. `json.loads` passes such text on, so it was accepted before, and a `jti`
  with one can be neither stored nor acknowledged: it cannot be encoded as UTF-8.
- A SET whose `jti` holds the character U+0000 is rejected as `invalid_request`. It is Unicode
  and JSON writes it as `\u0000`, so this is a limit of the receiver like the 255 characters of
  a `jti`, not a rule of a specification: PostgreSQL keeps that character in no text column.
- A SET with an event whose name in `events` is empty or blank is rejected as `invalid_request`
  (RFC 8417, section 2.2: the name of an event is a URI). It was accepted before, and the event
  without a type was handed to the handlers next to the real ones.
- `ErrorCode` is defined in `easyssf.core` (`easyssf.core.ErrorCode`), where a transmitter reads
  the codes as well, and has the two codes of RFC 8935, section 2.4 it lacked,
  `ACCESS_DENIED` and `AUTHENTICATION_FAILED`. `easyssf.receiver.ErrorCode` is the same class.
- The Keycloak of the examples is 26.8.4-0 (was 26.8.2-3).
- The examples moved from `examples/` to `examples-receiver/`, to make room for the examples of
  the transmitter: `examples-receiver/keycloak` and `examples-receiver/fastapi/resource-server`.

### Fixed

- A name that is no event type is refused where event types are listed, in
  `StreamRequest(events_requested=...)`, `stream.events-requested`, and what a transmitter
  supports and a receiver may get: a misspelled alias was requested of a transmitter, or
  published in the metadata of one, as an event type that is no URI (RFC 8417, section 2.2). An
  alias is found in any case there. `register_alias` takes an absolute URI only; a text with a
  colon and a blank passed for one.
- `for_events` refuses a class the receiver makes no events of, a class of the application for
  instance: its handler was accepted and never called. The classes are `caep.Event`,
  `risc.Event`, `scim.Event`, `StreamEvent` and `GenericEvent`, and `Event` for all of them.
- A SET whose ECDSA algorithm does not go with the curve of its key (RFC 7518, section 3.4),
  `ES512` with a key of the curve P-384 for instance, is refused with `invalid_key` and no longer
  with `invalid_request`: the key is no key for that SET, which is what RFC 8935, section 2.4 has
  the code for.
- A poller that stops does not send its pending acknowledgements while the transmitter asked it
  to wait with `Retry-After`; they stay pending, as after any flush that does not get through.
- A polled SET whose `jti` an acknowledgement store cannot keep, one longer than 255 characters,
  one that is not Unicode or one with U+0000, could never be settled with a database store: the
  SET is rejected, but the report of the rejection could not be recorded, so the transmitter was
  never told and delivered the SET again for good. The same held for a SET listed under another
  key than its `jti`, which is reported under that key, as long as the transmitter likes. The
  poller now keeps such a report in memory until a request carried it, whatever the
  acknowledgement store, for at most 100 SETs and a `jti` of up to 8192 characters; these reports
  count for `max_ack_batch` like the others, go first, and are sent by the flush on stop. They
  are kept under the key the store uses, the transmitter or the endpoint, so that they are never
  sent to another one; the bound holds for all keys together, and when it is reached a report
  for the endpoint polled now takes the place of the oldest one that waits for another. A SET
  beyond those bounds is not reported and not settled: it is logged with a warning, and a long
  poll waits the interval before it asks for it again. A `jti` that is not Unicode goes back
  escaped, as it came.
- The description of an error report has U+0000 and surrogates without their pair replaced by
  U+FFFD, so that a store can keep it, and log messages and error descriptions show the first 64
  characters of a `jti` that is longer than 255.
- A poll no longer calls a failing handler up to a hundred times in a row. While the transmitter
  said `moreAvailable`, the poller asked for the next batch although no SET of the last one could
  be acknowledged or reported: these come back with the next request (RFC 8936, section 2.4), so
  with a handler that fails on the first SET and `poll.max-events` of 1 the same SET was fetched
  and handled a hundred times within one poll. More is now only asked for after a request
  settled a SET, as the Go receiver does; the SETs left are fetched with the next poll, after the
  interval. A SET that could not be settled and comes back next to the ones fetched behind it is
  handled once per poll, not with every request of it; this the Go receiver does not do yet.
- Handlers that are cancelled release the claim of their SET. When a poller stopped while a
  handler ran, the claim stayed until its lease ran out (`dedup.lease`, one minute by default), and
  the SET, delivered again, was left as being handled elsewhere until then. The claim is now given
  up before the cancellation goes on. A sync handler or `SessionTerminator` cannot be cancelled in
  its worker thread: its claim is renewed and released once the thread ended, so that the SET is
  not handled a second time next to it.
- `Receiver.start`, `stop` and `aclose` no longer overlap. A `stop` during a `start` stopped the
  transmitters started so far and left the others running in a receiver that counted as stopped;
  the calls now wait for each other.

## [0.9.0] - 2026-12-21

A release for receivers with several transmitters, and for authorization servers that take no
client secret, at parity with easyssf 0.9.0 for Java. The events of a transmitter only take
effect on the sessions and access tokens of the issuers it is responsible for: **a transmitter
that is not the issuer of the tokens and sessions has to be given that issuer with
`subject-issuers`, its events are ignored otherwise, and a `SessionTerminator` takes the issuers
as an argument.** Every transmitter can have a push endpoint of its own. The receiver
authenticates at the token endpoint with `private_key_jwt`, with a client assertion of its
platform or with its TLS client certificate. SETs may be signed with more algorithms than `RS256`
by default, a poll response has to be one (RFC 8936, section 2.3), and the fixes of the code
reviews of the Java receiver that apply here are in: the acknowledgements a poller sends when it
stops, verification requests that were never answered, and an `Authorization` header that could
reach the log.

### Security

- The events of a transmitter only take effect on the sessions and access tokens of the issuers it
  is responsible for: its own, the `iss` of its SETs, and the ones the receiver is told besides.
  The signature of a SET proves who sent it, not that the sender is responsible for the subject,
  and before a transmitter was trusted for every subject it named. Where an application has
  several transmitters, the identity providers of its tenants for instance, the one of a tenant
  could end the sessions and revoke the tokens of the users of another: with an `iss_sub`
  identifier that names the other issuer, or with an identifier that names none (`email`,
  `phone_number`, `opaque`, `scim`, a session without issuer), which matched the sessions of the
  users of every issuer.
  - `SessionTerminationHandler` and `TokenRevocationHandler` ignore an event whose subject names
    an issuer the transmitter is not responsible for, with a warning.
  - Subjects that name no issuer are matched within the issuers of the transmitter:
    `subject_matches_within` only matches claims whose `iss` is one of them.
  - **Breaking:** `SessionTerminator.terminate_sessions` and a function given as
    `session_terminator=` take the issuers as a second argument,
    `terminate_sessions(subject, issuers)`; pass them to `subject_matches_within`. The Java
    library added a default method instead, which keeps an implementation that ignores the
    issuers working; here, as in the Go port, the argument cannot be overlooked: a function that
    takes the subject only is refused with a `TypeError` when the receiver is built, and an
    implementation that ignores the issuers matches subjects without issuer across issuers.
  - **Changed behaviour:** a transmitter that is not the issuer of the tokens and sessions, an SSF
    service next to the identity provider for instance, has to be given that issuer:
    `easyssf.receiver.subject-issuers` (`easyssf.receiver.transmitters.<name>.subject-issuers`),
    `Transmitter.subject_issuers` or `ProcessorOptions.subject_issuers`. Its events were applied
    without before and are ignored otherwise. A session of a login that does not tell its issuer,
    without an `iss` claim, is not matched within issuers.
  - New API: `EventContext.subject_issuers`, `EventContext.is_subject_issuer`, the
    `subject_issuers` argument of `EventContext`, `ProcessorOptions.subject_issuers`,
    `Transmitter.subject_issuers`, `TransmitterConfig.subject_issuers` and
    `subject_matches_within`.
- The `transmitter` tag of `Metrics.set_received` took the `iss` of a rejected SET as it was,
  which is not verified at that point: whoever could reach the push endpoint could create a meter
  per request with made-up issuers. A rejected SET now counts for the transmitter `""` unless its
  `iss` is a transmitter of the receiver. A `Verifier` tells with the new optional protocol
  `KnowsIssuer`, which `JwtVerifier` and `IssuerRoutingVerifier` implement
  (`Processor.known_issuer`); a verifier of one's own that wraps one of them should pass
  `knows_issuer` on, or all rejected SETs count for no transmitter.
- The `Authorization` header of the push endpoint could end up in the log and in the health
  details (`streamRegistrationError`): the message of a `StreamError` carried the response body of
  the transmitter, and a transmitter that echoes the rejected stream configuration returns the
  `authorization_header` with it. The message now ends with the error code and description of an
  error document only (`err`, `error`, `description`, `error_description`), with the header
  replaced where a description quotes it.

### Added

- The receiver can authenticate at the token endpoint with a JWT signed with its private key,
  `private_key_jwt` (OpenID Connect Core 1.0, section 9; RFC 7523):
  `ClientCredentialsTokenProvider.with_private_key_jwt` for an RSA or EC key, with
  `ClientCredentialsOptions.client_assertion_algorithm` and `client_assertion_audience`. In the
  configuration: `easyssf.receiver.oauth2.client-authentication-method = private-key-jwt` and
  `easyssf.receiver.oauth2.private-key-jwt.*` (`private-key`, `private-key-password`, `key-id`,
  `algorithm`, `audience`). The key is a PEM file or the PEM content, encrypted or not
  (`load_private_key`, `parse_private_key_pem` of the new module `easyssf.receiver.clientauth`,
  with `ClientAssertionSigner`); `easyssf-receiver` names `cryptography`, which joserfc brought
  along already, as a dependency for it.
- The receiver can authenticate with a JWT it is given instead of one it signs (RFC 7523, section
  2.2), for platforms that issue a token for the workload, such as the projected service account
  token of a Kubernetes pod: `ClientAssertionProvider`, the protocol to obtain the assertion (a
  sync or async function is one too), `FileClientAssertionProvider`, which reads it from a file
  for every token request, and `ClientCredentialsTokenProvider.with_client_assertion`, where the
  client id is optional. In the configuration: `client-authentication-method = client-assertion`
  with `easyssf.receiver.oauth2.client-assertion.file` or the `client_assertion_provider=` of
  `Receiver`.
- The receiver can authenticate with its TLS client certificate, OAuth 2.0 Mutual-TLS Client
  Authentication (RFC 8705, `tls_client_auth` and `self_signed_tls_client_auth`):
  `ClientCredentialsTokenProvider.with_tls_client_authentication`, which sends `client_id` and no
  secret, and `client-authentication-method = tls-client-auth`, which needs no `client-secret`.
  The certificate is the one of the `httpx.AsyncClient` given as `http_client=`, which also calls
  the transmitter, so certificate-bound access tokens (RFC 8705, section 3) work at the stream
  management and poll endpoints. There is no `easyssf.receiver.http.ssl.bundle` as in the Java
  starter: Python has no counterpart of Spring's SSL bundles.
- `OAuth2Config.authentication_method` and the constants `CLIENT_SECRET_BASIC`,
  `CLIENT_SECRET_POST`, `PRIVATE_KEY_JWT`, `CLIENT_ASSERTION` and `TLS_CLIENT_AUTH`; the method
  names are accepted with `-` or `_`.
- A push endpoint per transmitter, next to the one for all of them.
  `easyssf.receiver.push.endpoints = per-transmitter` gives every transmitter that delivers by
  push an endpoint at the endpoint path followed by its name, `/ssf/push/default` and
  `/ssf/push/<name>`; `both` keeps the shared endpoint as well, and `shared`, the default, changes
  nothing. `Receiver.push_endpoints` are the endpoints the setting asks for by their path, served
  by the new `easyssf.receiver.asgi.push_endpoints_app` and
  `easyssf.receiver.wsgi.push_endpoints_wsgi_app`, and `Receiver.push_handler_for(name)` is the
  endpoint of one transmitter. The endpoint of a transmitter checks the `expected-auth-header` of
  that transmitter before it reads the body, which the shared endpoint of a receiver with several
  transmitters cannot, and rejects a valid SET of another transmitter of the receiver with
  `invalid_issuer`. A name that is not the one of a transmitter that pushes is answered with
  `404`. In the handler: `PushHandler.authenticate_for`, `handle_for` and `for_transmitter`, and
  the protocol `PushEndpoint`, which `push_app` and `push_wsgi_app` take.
- `easyssf-receiver-fastapi`: `push_router_for` mounts the endpoints `push.endpoints` asks for,
  and `push_router` takes the endpoint of one transmitter as well.
- `PushHandler.authenticate` checks the `Authorization` header of a push request before its body
  is read. `push_app`, `push_wsgi_app` and the router of `easyssf-receiver-fastapi` call it first,
  so a caller without the expected header no longer makes them read a body of up to 256 KiB. With
  several transmitters the expected header depends on the issuer of the SET and the body is still
  read first.
- `StreamVerification.pending_state_lifetime` (`DEFAULT_PENDING_STATE_LIFETIME`, 5 minutes) and
  `MAX_PENDING_VERIFICATION_STATES`: how long, and for how many at a time, the answer to a
  verification request is waited for, see Fixed.
- `PollerOptions.allow_empty_response` and `easyssf.receiver.poll.allow-empty-response`, see
  Changed.
- `DEFAULT_ACCEPTED_ALGORITHMS`, `MAX_JTI_LENGTH`, `FLUSH_TIME`, `VerifierOptions.logger`,
  `ClientCredentialsOptions.logger`, `HttpResponse.sent` and `has_desired_authorization_header`.
- `easyssf-test`: `TestTransmitter.push_authorization_header(stream_id)` returns the
  `Authorization` header the receiver set for a stream, which the stream configurations the test
  transmitter returns do not contain; `publish_jwks` publishes keys of any type;
  `require_private_key_jwt`, `require_client_assertion` with `sign_client_assertion`, and
  `require_client_certificate` make the token endpoint authenticate a client without a secret,
  `require_client_secret` restores the default and `client_authentication_failures()` tells why a
  client was refused. For mutual TLS, `new_tls_identity` makes self-signed certificates
  (`TlsIdentity`) and `await TestTransmitter.start_tls(...)` serves the transmitter over TLS on a
  loopback port (`TlsServer`), with `server.client(identity)` for the receiver; the access token
  is then bound to the certificate (RFC 8705, sections 2 and 3). With them the receiver is tested
  from the token request to an acknowledged SET with the three methods. `easyssf-test` names
  `cryptography` as a dependency for the certificates.

### Changed

- The default of the JWS algorithms accepted for SETs is `RS256`, `RS384`, `RS512`, `PS256`,
  `PS384`, `PS512`, `ES384` and `ES512` (was `RS256` only): the CAEP Interoperability Profile no
  longer asks for `RS256` and 2048-bit keys, so a transmitter may sign with another algorithm. The
  keys still come from the JWK Set of the transmitter only. Set
  `easyssf.receiver.set-validation.accepted-algorithms = [RS256]`
  (`VerifierOptions.accepted_algorithms`) for the former behaviour. The minimum RSA key size stays
  at 2048 bits.
- Algorithms on 256-bit elliptic curves, which draft-jones-jose-update-alg-recommendations
  deprecates for JOSE, are logged with a warning where they are used: `ES256`, `EdDSA` or
  `Ed25519` in the accepted algorithms for SETs, which still have to be configured, and a client
  assertion (`private_key_jwt`) signed with a key of the curve P-256.
- A SET whose `jti` is longer than 255 characters is rejected as `invalid_request`
  (`MAX_JTI_LENGTH`). The database stores of the other ports, and of
  `easyssf-receiver-sqlalchemy` to come, keep the `jti` in a column of that length, so such a SET
  could neither be remembered nor acknowledged and was delivered again for good.
- A poll response has to be one: a JSON object with a `sets` member that is a JSON object, empty
  if there are no SETs (RFC 8936, section 2.3), see Fixed. An answer with status `200` and an
  empty body, another document, no `sets` or a `sets` that is an array or a string fails the poll
  like a failed request, where it was taken for "no SETs" before. For a transmitter that answers
  a poll without SETs with an empty body or without `sets`, against the RFC, set
  `easyssf.receiver.poll.allow-empty-response = true` (`PollerOptions.allow_empty_response`); the
  first such answer is logged with a warning. A `sets` that is not a JSON object fails the poll in
  any case.
- A stream the receiver manages with push delivery and an `Authorization` header
  (`easyssf.receiver.push.expected-auth-header`) is updated at the transmitter on every start,
  unless the transmitter returns that very header in the stream configuration, see Fixed.
  Transmitters keep the header to themselves as a rule, so expect one `PATCH` of the stream per
  start where the stream was only looked up before.
- A `401` from the stream management or poll endpoint is answered with a second request only when
  the `Authorizer` of the transmitter authorizes the request differently after `invalidate`. A
  configured access token was sent twice before, to be refused twice.
- A user event of `TokenRevocationHandler` (`easyssf.receiver.revocation.user-event-types`) whose
  subject only names a session revokes that session, where it revoked nothing before; with a
  user in the subject it revokes all tokens of the user as before.
- A SET of a poll response that cannot be processed for a reason nobody expected, a store that
  fails for instance, shows in `Poller.last_poll_error` (`pollError` of the health) although the
  poll succeeded; it is left unacknowledged and the SETs that came with it are processed, as
  before.
- `InMemoryTokenRevocationStore` removes expired revocations at most once a minute, or once per
  `ttl` if that is shorter, see Fixed. They are no longer answered from the moment they expire,
  as before, and do not count for a revocation of the same subject that follows.
- `Transmitter.stop` stops the stream registrar whatever the poller did; a failure of the poller
  is raised after.
- `ClientCredentialsTokenProvider.with_private_key_jwt` aside, the token request of a client with
  a secret is unchanged; `client_secret_basic` already form-urlencoded client id and secret
  (RFC 6749, section 2.3.1), and `easyssf.receiver.oauth2.token-uri` already had to pass the URI
  policy, which the Java library does as of 0.9.0.
- The conformance tests run `release-v5.3.5` of the OpenID conformance suite (was
  `release-v5.3.2`), pinned by digest in `conformance/src/easyssf/conformance/settings.py`, the
  same as in the Java and Go repositories. The SSF receiver tests of the suite did not change
  between the two releases.

### Fixed

- A poll endpoint that answers with something else than a poll response no longer looks healthy.
  A `200` with `{"sets": []}`, with `{}` or without a body counted as a poll that found no SETs:
  the time of the last successful poll moved on, the health stayed healthy and the metrics
  counted a success, while the transmitter delivered nothing. Such an answer now fails the poll
  with a message that names RFC 8936, shows in `Poller.last_poll_error` and counts as a failure.
  The acknowledgements the request carried stay pending and are sent again, as nothing tells that
  the transmitter took them.
- `Poller.stop` sends all pending acknowledgements, not only the first batch. A request carries
  at most `max_ack_batch` of them, 1000 by default, and the flush on stop made one request, so
  with more pending the rest was lost with an in-memory store and the transmitter delivered those
  SETs again. The poller now sends batch after batch, for `FLUSH_TIME` (5 seconds) at most, which
  also bounds every request, and stops when a request fails or leaves as many pending as before.
- With long polling, a SET that could not be handled (a failing handler, another instance at work
  on it) made the poller send the next request at once, again and again, as the transmitter
  returns such a SET immediately. The poller now waits the interval unless a SET was acknowledged
  or reported.
- A changed `easyssf.receiver.push.expected-auth-header` did not reach an existing stream: the
  registrar reused a stream with the desired delivery and events without sending the header, the
  transmitter went on sending the former one and every push was answered with `401`.
- A verification SET that was delivered again, after a handler failed on it or as a duplicate, was
  rejected with `invalid_state` when another verification was pending or
  `reject_unrequested_state` was set: its state was used up by the first delivery. An answered
  state is now accepted again for the lifetime of a verification request.
- A verification request that was never answered made `StreamVerification` reject every later
  verification event with another `state` as `invalid_state`, until the application was
  restarted. With several instances that is the rule rather than the exception, as the answer may
  be pushed to another instance than the one that asked. A request is now forgotten after 5
  minutes, and at most 100 are waited for at a time.
- `InMemoryTokenRevocationStore` no longer goes through all revocations with every new one, which
  made a burst of revocations take quadratic time, seconds for some ten thousand.

Not ported, as the Python receiver did not have the fault: SETs rejected with `invalid_key` while
the JWK Set cannot be retrieved (`HttpJwkSetSource` reports the outage for every SET), the timeout
that ended with the head of a response (the timeout of a call covers its body), and a `stop` that
fails with the acknowledgement store (the flush is best effort). Spring Session, the session index
of the starter and Spring Boot 4.2 have no counterpart here.

## [0.8.0] - 2026-12-05

A release of maintenance, at parity with easyssf 0.8.0 for Java: the protocol behaviour, the API
and the settings are those of 0.7.0.

### Changed

- The distributions pin each other to the `0.8` series (`easyssf-core>=0.8,<0.9`): an application
  raises all of them together, a 0.7 and a 0.8 distribution do not install side by side.
- The distributions are tested with joserfc 1.8.0 (was 1.7.7), httpx 0.29.0 (was 0.28.1) and
  FastAPI 0.165.0 (was 0.162.0); the requirements stay `joserfc>=1.7,<2`, `httpx>=0.28,<1` and
  `fastapi>=0.115,<1`.
- The Keycloak of the examples is 26.8.2-3 (was 26.8.1).

## [0.7.0] - 2026-11-02

The first release: the port of easyssf 0.7.0 for Java to Python, after the Go, .NET and Rust
ports, at feature parity with the Java library.

### Added

- `easyssf-core` (`easyssf.core`, the vocabulary: SETs, subjects, stream configuration, transmitter
  metadata and the typed CAEP, RISC and SCIM events), `easyssf-receiver` (`easyssf.receiver`, the
  asyncio receiver: verification, de-duplication, push and poll, stream management, typed
  handlers, token revocation and session termination) and `easyssf-test` (`easyssf.testing`, the
  in-process test transmitter). The distributions pin each other to the `0.7` series
  (`easyssf-core>=0.7,<0.8`).
- `easyssf-receiver-fastapi` (`easyssf.fastapi`): the push endpoint as an `APIRouter`
  (`push_router`, `push_router_for`), the rejection of revoked access tokens as a dependency
  (`revocation_dependency`) or as the ASGI `RevocationMiddleware`, the receiver's lifecycle as a
  lifespan (`receiver_lifespan`) and its health as a route (`health_router`).
- The hardening of easyssf 0.7.0 for Java: `StreamClient` checks the issuer of every stream
  configuration the transmitter returns (SSF 1.0, section 8.1.1) and raises `IssuerMismatchError`;
  `StreamRegistrar` deletes a stream it created with the wrong issuer and leaves an existing one
  alone. Every poll request passes the URI policy check, the acknowledgements `Poller.stop()`
  flushes included. A SET the poll response lists under a key other than its `jti` (RFC 8936,
  section 2.4) is reported to the transmitter as `invalid_request` under that key. A response
  body larger than `easyssf.receiver.http.max-response-size` (`4MB` by default, bound as Spring's
  `DataSize`: `DataSize`, `parse_data_size`, `format_data_size`) fails the call with
  `ResponseTooLargeError`, counts as the transmitter being unavailable and is not tried again.
- A SET whose claim was taken over by another instance while the handlers ran (they outlived the
  `dedup.lease`) is not acknowledged by the late instance: `Processor.process` raises
  `InProgressError`, the push endpoint answers `503` and the poller does not acknowledge, so that
  the acknowledgement comes from the instance that records the success. `JtiDedupStore.processed`
  returns whether it recorded the success, and only an explicit `True` acknowledges. The Java,
  Go, .NET and Rust ports return the result of the handlers in this case.
- `ReceiverConfig.from_mapping` reports a key it does not know as a configuration failure, with
  the key it resembles (`push.expected-auth-headers: unknown setting, did you mean
  'expected-auth-header'?`), where the Spring Boot, .NET and Go bindings ignore it;
  `from_mapping(..., strict=False)` ignores it as well.
- `Receiver` owns the HTTP clients it makes itself: `Receiver.aclose()` stops the receiver and
  closes them, a client given as `http_client=` stays open; `async with receiver:` and
  `receiver_lifespan` close the receiver on exit. `Receiver.start()` rolls back when a transmitter
  fails to start, and `Receiver.stop()` stops every transmitter even when one fails to.
- The conformance harness (`conformance/`, not published): the OpenID conformance suite's four SSF
  receiver test plans against the receiver, with the suite started by testcontainers-python.
- `examples/fastapi/resource-server`, the port of the Spring Boot resource server example after
  the Go one: an OAuth2 resource server on FastAPI against the Keycloak of `examples/keycloak`
  that registers its stream (push, or `--poll`) and rejects access tokens once their session was
  revoked.

[Unreleased]: https://github.com/easyssf/easyssf-python/compare/v0.9.0...HEAD
[0.9.0]: https://github.com/easyssf/easyssf-python/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/easyssf/easyssf-python/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/easyssf/easyssf-python/releases/tag/v0.7.0
