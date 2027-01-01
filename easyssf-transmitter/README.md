# easyssf-transmitter

A minimal SSF transmitter for Python. It is a **proof of concept and not published**: it is built
and tested with the project, marked experimental, and not among the distributions easyssf uploads
to PyPI (`Private :: Do Not Upload`). Its purpose is to use the types of `easyssf-core` from the
producing side before easyssf 1.0 fixes them, and to be something the receiver can be tested
against. Its API may change in any release. The port of
[`easyssf-transmitter`](https://github.com/easyssf/easyssf/tree/main/easyssf-transmitter) of the
Java library, on the same terms; `easyssf-core` and `easyssf-receiver` do not depend on it.

What it does:

- publishes the transmitter metadata (SSF 1.0, section 7), for an issuer with and without a path,
  and its JWK Set;
- lets a receiver create, read, update, replace and delete its stream, read and set its status,
  add and remove subjects, and ask for a verification event (section 8.1); requests are read with
  the strict parser of the core, which names the member it refuses;
- authenticates receivers with a fixed bearer token, a JWT access token (RFC 9068, `at+jwt`,
  with `exp` required) or a token its authorization server is asked about (RFC 7662), bound to
  a certificate (RFC 8705) or a key (DPoP, RFC 9449) or not, with read or manage access
  (`ssf.read`, `ssf.manage`);
- signs one SET per event and stream (RFC 8417, `typ: secevent+jwt`) and delivers it through an
  outbox, **pushed** (RFC 8935) or **polled** (RFC 8936);
- takes events of any type from the application: CAEP, RISC and SCIM Events, and with
  `GenericEvent` the application's own;
- lets the application say who gets what: the subject as each receiver knows it, the payload a
  receiver gets, and whether a stream gets an event at all;
- changes its signing key while SETs are on their way, tells metrics and a tracer what it does,
  and shows whoever operates it its streams, what waits and what was given up, after asking an
  authorizer of the application whether the caller may;
- keeps the header a receiver wants on its pushes where the application says, in a vault for
  instance;
- speaks the legacy profile of the drafts before SSF 1.0 to the receivers that need it.

## Using it

```python
from easyssf.core import caep
from easyssf.core.signing import Signer
from easyssf.core.subjects import iss_sub
from easyssf.transmitter import (
    FixedTokenAuthenticator,
    Transmitter,
    TransmitterEndpoints,
    TransmitterSettings,
    transmitter_app,
)

settings = TransmitterSettings("https://idp.example", events_supported=["CaepSessionRevoked", "CaepCredentialChange"])
transmitter = Transmitter(settings, Signer(private_key, key_id="2026-12"))
endpoints = TransmitterEndpoints(transmitter, FixedTokenAuthenticator("receiver", access_token))
app = transmitter_app(endpoints)  # any ASGI server, or mounted in a framework

await transmitter.start()  # the drainer of the outbox

# when a session ends
await transmitter.publish(
    caep.Event.of("CaepSessionRevoked", {"reason_admin": {"en": "Logged out"}}), iss_sub("https://idp.example", user_id)
)
```

`TransmitterSettings` is what makes one transmitter differ from another: its issuer, the events it
supports, the delivery methods it offers, which subjects a stream gets by default, the audience of
its SETs. Both the metadata it publishes and how it behaves follow from them.

`TransmitterEndpoints.handle` takes a request (method, URL, headers, body) and returns status,
headers and body; `transmitter_app` serves it as an ASGI application. Several transmitters, one
per tenant, are given as a list: a request goes to the transmitter whose issuer its URL is below.

| Endpoint, below the issuer | |
|---|---|
| `/.well-known/ssf-configuration` (before the path of the issuer) | transmitter metadata |
| `/.well-known/sse-configuration` (before the path of the issuer) | the metadata of the legacy profile, where the transmitter speaks it |
| `/jwks` | JWK Set |
| `/streams` | stream configuration: `POST`, `GET`, `PATCH`, `PUT`, `DELETE` |
| `/status` | stream status: `GET`, `POST` |
| `/subjects/add`, `/subjects/remove` | subjects of a stream; without the colon the examples of the specification have, which some HTTP clients and proxies send percent-encoded. A receiver has the endpoints from the metadata |
| `/verify` | verification request |
| `/poll/{stream_id}` | poll delivery |

The metadata and the JWK Set are public documents, and a page of another origin may read them:
they are answered with `Access-Control-Allow-Origin: *`, and a preflight request for them is
answered (CORS). OpenID Connect Discovery recommends that, and so does the draft of SSF 1.1
(section 7.2), so that a client in a browser can find a transmitter and verify a SET.
`TransmitterEndpoints(..., cors_enabled=False)` turns it off. The other endpoints need a token and
never permit a request of another origin. A framework that answers preflight requests itself can
ask `permits_cross_origin(url)`.

## What a receiver may do

A `ReceiverAuthenticator` says who is calling and with what access (CAEP Interoperability Profile
1.0, section 2.7): `READ` (`ssf.read`) for reading the configuration and the status of its streams
and for polling them, `MANAGE` (`ssf.manage`) for everything. A request that needs more is
answered with 403 and `insufficient_scope` (RFC 6750, section 3.1), credentials nobody knows with
401. A stream of another receiver is answered like one that does not exist.

- `FixedTokenAuthenticator(name, token)` knows one receiver by one bearer token.
- `JwtAccessTokenAuthenticator(issuer, keys)` knows the clients of an authorization server by its
  JWT access tokens: typed `at+jwt`, signed with a key of the server, for the issuer of the
  transmitter as audience, with `exp` required. The keys are a JWK Set or
  `AuthorizationServerKeys(issuer, client)`, which reads them from the metadata of the server
  (RFC 8414).
- `any_of(...)` asks several.

## Receiver registrations

A receiver need not be registered: one that is not gets what the transmitter offers to everybody.
A `ReceiverRegistration` limits and describes one receiver of one transmitter:

| | |
|---|---|
| `client_id` | The OAuth 2.0 client the receiver is; `find_by_client_id` finds the registration from the client of an access token. |
| `events` | The event types it may get, out of the ones the transmitter supports: the `events_supported` of its streams. By alias or URI, and the name of an event family for all its event types (`caep`), as in `events_supported` of the settings. |
| `delivery_methods` | The delivery methods it may ask for. |
| `push_endpoint_patterns` | Where the transmitter may push its SETs. A pattern is a URL with scheme, host and path, which a push endpoint has to be exactly; such a URL without a query followed by `*`, which it has to begin with (`https://acme.example/ssf/*`; the query of the endpoint is whatever the receiver chose); or a scheme followed by `://*`, for development. Scheme, host and port are always the ones of the pattern, there is no wildcard for a part of a host, and a pattern that is none of the three, or that no endpoint fits, is refused when it is configured. Asked when a stream is created or changed and again before every push. |
| `audience` | The `aud` of its SETs. |
| `access` | The most it may do, whatever its credentials allow. |
| `min_verification_interval`, `inactivity_timeout` | Its own, where they differ from the transmitter's; zero for no limit. |
| `default_stream_status` | `PAUSED` where a new stream is looked at before it is delivered to and what is published meanwhile is kept, `DISABLED` where it is not. The application enables such a stream with `Transmitter.set_status`. |
| `verify_stream_after_creation`, `verification_regardless_of_status` | See below. |
| `attributes` | What the application keeps with it. |

```python
receivers = InMemoryReceiverRegistrationStore()
receivers.save(
    issuer,
    ReceiverRegistration(
        "acme",
        client_id="acme-client",
        events=["CaepSessionRevoked"],
        push_endpoint_patterns=["https://acme.example/ssf/*"],
    ),
)
transmitter = Transmitter(settings, signer, registrations=receivers)
```

**Verification.** A receiver may ask for a verification of a stream once in
`min_verification_interval`, a minute by default, which the stream configuration tells it; a
request that comes sooner is answered with 429 and `Retry-After`. With
`verify_stream_after_creation` in the settings, or in the registration of one receiver, a stream
gets a verification event when it was created: nobody asked for it, so it has no `state` and does
not count for the interval. Some receivers wait for that event before they take a stream as
working, Apple Business Manager among them. A pushed stream gets it after
`verify_stream_after_creation_delay`, a second and a half, so that it does not arrive before the
answer that tells the receiver its stream. A verification event follows the status of the stream
like any other event (SSF 1.0, section 8.1.2), which the conformance suite tests; with
`verification_regardless_of_status` in the registration of a receiver it is sent to its paused and
its disabled stream too, as Keycloak does, going by section 8.1.4.

**Receivers that went quiet.** With `inactivity_timeout` in the settings a stream tells its
receiver how long it may stay away (`inactivity_timeout`, section 8.1.1), and the transmitter acts
when it does: it pauses the stream, which is the default, disables or deletes it
(`inactivity_action`). Activity is a request of the receiver for the stream: a poll, or a call to
the stream management API. A receiver whose stream was paused or disabled is told with a stream
updated event. When a receiver was last seen is noted at most once in a tenth of the timeout. The
drainer looks for quiet streams with every tick; `expire_inactive_streams()` does it on demand.

## Access tokens

`FixedTokenAuthenticator` knows one receiver by one token. `JwtAccessTokenAuthenticator` verifies
a JWT access token (RFC 9068) with the keys of its authorization server, without asking it: a
token that was revoked is accepted until it expires. `IntrospectionAuthenticator` asks the
authorization server about every token (RFC 7662), so a token may be opaque and one that was
revoked is refused from then on:

```python
from easyssf.transmitter import HttpTokenIntrospector, IntrospectionAuthenticator

introspector = HttpTokenIntrospector(client, "https://login.example/introspect", "transmitter", client_secret)
authenticator = IntrospectionAuthenticator("https://login.example", {"acme-client": "acme"}, introspector)
```

The transmitter authenticates there with `client_secret_basic`, `client_secret_post` or
`client_secret_jwt` (`ClientAuthentication`). A JWT of another issuer is not shown to the
authorization server; `cache_duration` keeps an answer for a while, and a revoked token is
accepted for that long at most. A fault of the call refuses the token.

For both, a token has to be for the transmitter (`aud` is its issuer, or `audience=`) and issued
to the client itself (`client_credentials_only`: its `sub` is the client, or what
`client_token_claims` says, `preferred_username=service-account-{client_id:lowercase}` for
Keycloak). The client is read from `client_id` or `azp`.

**A token that names its holder in `cnf` is a token for that holder only.**

| The token is bound to | It is accepted |
|---|---|
| nothing | with the `Bearer` scheme |
| a certificate (`x5t#S256`, RFC 8705) | from the caller that presented that certificate in the TLS handshake: `EndpointRequest.client_certificate`, which `transmitter_app` reads from the TLS extension of ASGI where the server has it |
| a key (`jkt`, RFC 9449) | with the `DPoP` scheme and one proof for the method and the URL of the request and for this token, signed with that key and not seen before; with `dpop_proof_verifier=DpopProofVerifier()`, and not at all without |
| something else (`jwk`, `kid`, `jku`, `jwe`, `osc`) | not at all: it cannot be checked here |

`DpopProofVerifier` remembers the proofs it has seen in a `DpopProofStore`, in memory by default;
several nodes need one store for all of them, or a proof is good once per node. The transmitter
gives out no nonce.

## Who gets what

By default every stream that delivers the type of an event and follows its subject gets the event
as it was published. An application that knows better says so to the `Transmitter`:

| | |
|---|---|
| `subject_mapper` | A `SubjectMapper` says how a receiver knows a subject: `to_receiver` gives the `sub_id` of a SET for a stream, pairwise identifiers for instance, or nothing for a receiver that is not to hear of the subject; `from_receiver` takes a subject a receiver adds or removes back to the one the application publishes, and a subject that is none of the receiver's is answered with 404. `subject_mapper(to_receiver, from_receiver)` makes one of two functions. |
| `event_mapper` | An `EventMapper` says what the payload is for a receiver; `None` keeps the event from it. A subject inside the payload is mapped with `context.to_receiver(...)`, so that it is the identifier of `sub_id`. `chain_event_mappers` asks several. |
| `event_filter` | A `StreamEventFilter` decides whether a stream gets an event about a subject at all, whatever its receiver registered. |
| `subject_matcher` | A `SubjectMatcher` names the subjects that stand for the subject of an event, a trust domain for its workloads (`uri_origin_matcher`), which a receiver may have added or removed. |

A mapper is handed a `MappingContext` with the stream, the receiver, its registration and its
`client_id`. The events about a stream itself, verification and stream updated, are not mapped.

## Delivery

A signed SET is written into the outbox as an entry owned by its stream, in one of four states:
`PENDING` (waits to be pushed or fetched), `HELD` (its stream is paused), `DELIVERED` (kept for
an hour, so that the same SET is not queued twice) and `DEAD_LETTER` (given up, kept for a week,
with the cause).

A drainer pushes one SET per request, the SETs of one stream in the order they were queued. It
runs when a SET is queued and every five seconds.

| The receiver | The entry |
|---|---|
| accepts the SET | is delivered |
| refuses it with 400 (RFC 8935, section 2.3) | is given up, as it would be refused again |
| answers 429 or 503 with `Retry-After` | is put off until then; no attempt is counted |
| fails in another way, or cannot be reached | is tried again after 1 s, 5 s, 30 s, 2 min, 10 min, 1 h, 6 h and 24 h, and given up after the ninth attempt, about 31 hours later |

After a failure the other SETs of that stream are left for the next tick. A SET that waits to be
pushed for a stream that is polled by now (the receiver changed the delivery of its stream while
the SET was being queued) is not given up: the drainer hands what waits for the stream over to
the poll, under the lock streams are changed under, and looks again five seconds later if
another node holds that lock or the hand-over failed, without counting an attempt. A push that
is under way when its stream becomes a polled one is finished first: if the receiver accepts the
SET it is delivered and not offered to the poll as well, and if the push fails the SET is handed
over at once: no attempt is counted, as it might be the last one of a SET that is to be fetched.
A SET the receiver refused is given up all the same. A poll gets the SETs that wait to be fetched, never one that
waits to be pushed. A polled SET is handed
out until its receiver acknowledges it; one the receiver reports an error for (`setErrs`) is given
up and not sent again; one nobody fetched is given up after a week. Delivery is at least once.

**The `Authorization` header of the pushes** is a secret the transmitter has to send again and
again, so it cannot keep a hash of it. By default it is kept with the stream, in clear text.
`Transmitter(secret_store=...)` takes a `SecretStore` that keeps it elsewhere, in a vault for
instance: `store(context, secret)` returns a reference the stream is kept with in its place,
`resolve(context, reference)` is asked right before every push and for nothing else, and
`delete(context, reference)` is told when the stream is deleted or got another header. A store
that cannot put a secret away refuses the request of the receiver; one that cannot be asked, or
has the secret no more, has the push tried again later, as a SET is never pushed without the
header its receiver asked for; one that cannot remove a secret is logged.

**Stream status** (SSF 1.0, section 8.1.2): a paused stream holds its events and delivers them
when it is enabled again; a disabled stream drops what waits and what comes. Only the stream
updated event, with which the transmitter tells a receiver of a status the application set
(`Transmitter.set_status`), goes out whatever the status is. A verification event follows the
status like any other event.

**A stream that is disabled and enabled again** delivers nothing that was queued for it before.
A stream counts how often it was disabled as its generation, a SET is queued with the generation
of the stream its publisher read, and a SET of an earlier generation is dropped at push and at
poll. A poll that drops such SETs reads again for the places they took, three times at most, and
builds its answer from the last read only.

**Publishing inside a transaction.** `publish` queues the SET at once and hands the push to
`after_commit`, a callable that runs a task after the commit of the caller's transaction (at once
by default). A push that does not happen then is picked up by the next tick of the drainer, and
`reconcile_streams`, which runs at start, puts right what waits for streams whose status changed
meanwhile.

**Where the transmitter calls out.** Push endpoints are `https` only unless a URL is named in
`insecure_push_endpoint_urls`, for development, by the patterns a registration has; the policy is asked when a stream is created or
its delivery changed and again before every push. The metadata and the keys of an authorization
server are fetched over `https` only as well, and an issuer without a host, or with a query or a
fragment, is refused before any URL is built from it (RFC 8414, section 2). Redirects are not
followed.

## The signing key

A `Transmitter` takes a `Signer`, or `SigningKeys` for a key that changes: it signs with one key
and publishes others besides. A key changes in three steps, as a receiver caches the JWK Set:

```python
keys = SigningKeys(Signer(current), published=[Signer(coming)])  # 1. publish the next key ahead
transmitter = Transmitter(settings, keys)
keys.rotate(Signer(coming))  # 2. sign with it
keys.retire(current_key_id)  # 3. when its SETs are delivered or given up
```

`SigningKeys.of_jwk_set(text)` reads them from a JWK Set as a file or a secret holds it: the first
private key signs and all are published, by their public part. A key id names one key for good.

## Operating it

`transmitter.outbox_administration` is the outbox as an operator sees it: `counts(push)` by
status, `dead_letters(push, limit)` with the cause and the error of the last attempt,
`retry(push, ids)` to queue anew what was given up or delivered, with all its attempts, and
`delete(push, ids)`. An entry is named by its stream and its `jti`.

`transmitter.stream_administration` is the streams as an operator sees them, of every receiver:
`streams()` and `find(stream_id)`, `update_status(stream_id, state, reason)` which tells the
receiver with a stream updated event and leaves a stream alone that has the status already,
`delete_stream(stream_id)`, `send_verification(stream_id)` and `expire_inactive_streams()`. A
stream holds what stands for the header of its pushes: leave it out of what people are shown.

**Who may operate the transmitter** is asked of `Transmitter(authorizer=...)`, a function of a
`TransmitterOperation` (`stream:read`, `stream:status`, `stream:delete`, `stream:verify`,
`stream:expire`, `outbox:read`, `outbox:retry`, `outbox:delete`) and an `AuthorizationContext`
(the issuer, and the receiver and the stream where the operation is about one). It returns, or
raises `AccessDeniedError` or what the framework of the application raises; it may be a coroutine
function. The caller is not handed over: the authorizer reads it from where the application keeps
it, a context variable its middleware sets for instance.

```python
def authorizer(operation: TransmitterOperation, context: AuthorizationContext) -> None:
    if operation.value not in current_user.get().permissions:
        raise AccessDeniedError(operation)


transmitter = Transmitter(settings, signer, authorizer=authorizer)
await transmitter.stream_administration.update_status(stream_id, StreamState.PAUSED, "maintenance")

with as_system():  # a job of the application itself: nobody is asked
    await transmitter.outbox_administration.retry(True, ids)
```

The two administrations ask it before they do or return anything, and for one stream or entry
also when there is none, so that whoever may not look does not learn whether it is there.
Everything is allowed by default. It is not asked for what a receiver does with its own stream,
nor for the methods of `Transmitter` itself (`set_status`, `verify_stream`, `remove_stream`,
`expire_inactive_streams`), which are for the code of the application. `as_system()` holds for
the task it is entered in and the tasks started inside it, as context variables are copied;
Java's `asSystem` holds for the thread only.

`Transmitter(metrics=...)` takes a `TransmitterMetrics` and tells it what was queued, what a
stream did not get and why (`SuppressReason`), what became of every push with its duration, what
was given up, what a poll fetched and settled, and the verifications that were queued and
refused. `Transmitter(observations=...)` takes a `TransmitterObservations`, context managers a
tracer puts its spans in: around a publication, where a SET is queued, and around its push. What
the tracer hands over when a SET is queued is kept with the SET in the outbox and handed back at
its push, on whichever node that is. A receiver gets the trace context with its pushes only where
its registration says `trace_propagation`. Neither has an implementation here: subclass
`NoopTransmitterMetrics` and `NoopTransmitterObservations` over OpenTelemetry or Prometheus.

## The legacy profile

Some receivers were built against the drafts before SSF 1.0 (the Shared Signals and Events
Framework with CAEP events) and never moved on; Apple Business Manager and Apple School Manager
are. `TransmitterSettings(profiles=[Profile.SSF_1_0, Profile.SSE_CAEP])` publishes the legacy
metadata at `/.well-known/sse-configuration` next to the one of SSF 1.0, with the same endpoints,
and a receiver whose registration says `profile=Profile.SSE_CAEP` may name the delivery methods
as the drafts did and gets its SETs in their shape: no `sub_id` and no `txn`, and the subject in
the event, the members of a complex subject side by side and a simple subject as its `user`.
Every other receiver gets SSF 1.0, and so does a receiver of the drafts from a transmitter that
does not speak them.

## In a database

`easyssf.transmitter.sql` keeps the streams, their subjects, the receiver registrations and the
outbox in the database of the application, on SQLAlchemy 2 with a sync or an async engine
(`easyssf-transmitter[sql]`):

```python
from easyssf.core.sql import Operations
from easyssf.transmitter.sql import migrate, stores

operations = Operations(engine)
await migrate(operations)  # or require_tables(operations), which only checks
transmitter = Transmitter(settings, signer, **stores(operations))  # the four stores and the lock
```

The tables are the ones of `easyssf-transmitter-jdbc` of the Java library (`EASYSSF_OUTBOX`,
`EASYSSF_STREAM`, `EASYSSF_STREAM_SUBJECT`, `EASYSSF_RECEIVER`, `EASYSSF_LOCK`), from copies of its
scripts: `schema.sql` for a new database, the numbered scripts of `migration/` otherwise, which
`migrate` applies once each and notes in `EASYSSF_SCHEMA_VERSION` as the component `transmitter`,
next to the rows of a receiver in the same database. Everything is looked up by the SHA-256 of
what it stands for, so the default collations of MySQL and MariaDB do not take one receiver or
`jti` for another.

Streams and what waits for them survive a restart, and several nodes of an application deliver
from one outbox: a node claims a SET before it pushes it, with one `UPDATE` only one node wins,
and a claim a node left behind when it died ends after `OutboxSettings.claim_lease` (5 minutes).
The same event published by two nodes under one idempotency key is one SET. The `Authorization`
header of a push stream is in the table `EASYSSF_STREAM`: protect it like a secret, or keep it
elsewhere with a `SecretStore`, see Delivery.

The streams of a transmitter are changed under a lock, so that the rules that hold across the
streams of a receiver are checked against streams no other node is changing: `SqlTransmitterLock`
is a row with a lease of 30 seconds in `EASYSSF_LOCK`, under the name the Java library uses. A
change that does not get the lock within 10 seconds is answered with 409.

What it does not do: the nodes do not agree on one of them for a stream, so SETs of one stream
may be pushed by two nodes at once and arrive out of order; the Java library orders them with
its claims. The rows are written the way the Java library
writes them, but a Java and a Python transmitter on the same rows were not tried. SQLite,
PostgreSQL, MySQL and MariaDB are tested by the database tests, Oracle Database (23ai or newer)
and Microsoft SQL Server on a database somebody started, see the
[README of the receiver stores](../easyssf-receiver-sqlalchemy/README.md#tests); their tables are
`schema-oracle.sql` and `schema-sqlserver.sql` (`schema_sql(product_name)`). On SQL Server the
queries that look through the outbox pass over locked rows (`READCOMMITTEDLOCK`, `READPAST`), so
that a SET an application queued in a transaction it has not committed does not stop the drainer
and the polls of all streams.

## Publishing an event more than once

`publish(event, subject)` makes a new SET every time. `publish(event, subject,
idempotency_key=...)` takes a key that names what happened: the SET of a stream gets a `jti` made
of the key, the event type and the stream (their SHA-256), so the same event is the same SET every
time, and the outbox takes it once for as long as it keeps the entry. `txn=` gives the SETs of one
occurrence one transaction id (RFC 8417, section 2.2).

## Limits

- **In memory by default**: streams and undelivered SETs are gone with the process unless the
  transmitter is given the database stores, see [In a database](#in-a-database). An event is
  tied to the transaction that caused it only through `after_commit`: the stores write with
  transactions of their own, not with the one of the application.
- **One stream per receiver**, a second `POST` is answered with 409; or, with
  `stream_per_delivery_method`, one stream that is pushed to and one that is polled, which deliver
  different event types. Unlike the Java transmitter, an event type does not move from one stream
  to the other when the receiver asks the other for it.
- **Poll requests are answered at once**, also with `returnImmediately: false`.
- **A failed push is tried again by the clock, not by the order**, so SETs may arrive out of order
  after a failure.
- **`authorization_header` of a push stream is write-only**: it is used for the pushes and not
  returned when the stream is read.
- Members the transmitter supplies (`iss`, `aud`, `events_supported`, `events_delivered`) are
  ignored on create and have to match on update and replace.
- **Subjects are matched by what they are** (SSF 1.0, section 8.1.3.1): a registration counts for
  an event when it is the subject of the event, one or some of the members of a complex subject,
  or what a `SubjectMatcher` names. With `default_subjects` `NONE` a stream gets the events of
  the subjects its receiver added; with `ALL` all but the ones it removed.
- The `verified` member of an add-subject request is ignored.
- **A DPoP proof is compared with the URL as the application was called**, without query and
  fragment. `transmitter_app` builds that URL from the path ASGI decoded, so a proof for a path
  with percent escapes does not fit there; `TransmitterEndpoints.handle` with the URL as it was
  sent does.
- Not ported from the Java proof of concept: implementations of the metrics and the tracing.
  Java has them over Micrometer in the library; here an implementation over OpenTelemetry is a
  distribution of its own, as for the receiver, and there is none yet.

## Tests

`uv run pytest easyssf-transmitter` runs in-process and needs neither network nor Docker. Every
test runs twice, with the state in memory and in the tables of `easyssf.transmitter.sql` on
SQLite; with `EASYSSF_DATABASE_TESTS=true` also on PostgreSQL, MySQL and MariaDB in containers. The
end-to-end tests run the receiver of easyssf against the transmitter, polled and pushed. The
transmitter plans of the OpenID conformance suite, in which the suite plays the receiver, are in
[`conformance/tests/test_transmitter_plans.py`](../conformance/tests/test_transmitter_plans.py):

```sh
cd conformance && EASYSSF_CONFORMANCE_TESTS=true uv run pytest tests/test_transmitter_plans.py -v   # needs Docker
```
