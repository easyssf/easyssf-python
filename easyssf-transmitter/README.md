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
- authenticates receivers with a fixed bearer token or a JWT access token (RFC 9068, `at+jwt`,
  with `exp` required), with read or manage access (`ssf.read`, `ssf.manage`);
- signs one SET per event and stream (RFC 8417, `typ: secevent+jwt`) and delivers it through an
  outbox, **pushed** (RFC 8935) or **polled** (RFC 8936);
- takes events of any type from the application: CAEP, RISC and SCIM Events, and with
  `GenericEvent` the application's own.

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
transmitter.publish(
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
| `/jwks` | JWK Set |
| `/streams` | stream configuration: `POST`, `GET`, `PATCH`, `PUT`, `DELETE` |
| `/status` | stream status: `GET`, `POST` |
| `/subjects/add`, `/subjects/remove` | subjects of a stream; without the colon the examples of the specification have, which some HTTP clients and proxies send percent-encoded. A receiver has the endpoints from the metadata |
| `/verify` | verification request |
| `/poll/{stream_id}` | poll delivery |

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
| fails in another way, or cannot be reached | is tried again after 1 s, 5 s, 30 s, 2 min, 10 min, 1 h and 6 h, and given up after the eighth attempt |

After a failure the other SETs of that stream are left for the next tick. A polled SET is handed
out until its receiver acknowledges it; one the receiver reports an error for (`setErrs`) is given
up and not sent again; one nobody fetched is given up after a week. Delivery is at least once.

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
`insecure_push_endpoint_urls`, for development; the policy is asked when a stream is created or
its delivery changed and again before every push. The metadata and the keys of an authorization
server are fetched over `https` only as well, and an issuer without a host, or with a query or a
fragment, is refused before any URL is built from it (RFC 8414, section 2). Redirects are not
followed.

## Publishing an event more than once

`publish(event, subject)` makes a new SET every time. `publish(event, subject,
idempotency_key=...)` takes a key that names what happened: the SET of a stream gets a `jti` made
of the key, the event type and the stream (their SHA-256), so the same event is the same SET every
time, and the outbox takes it once for as long as it keeps the entry. `txn=` gives the SETs of one
occurrence one transaction id (RFC 8417, section 2.2).

## Limits

- **Everything is in memory**: streams and undelivered SETs are gone with the process, and an
  event is tied to the transaction that caused it only through `after_commit`. There is no
  database store; easyssf-python has none for the receiver yet either.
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
- **Subject matching is simplified.** A registration counts for an event when it is the subject of
  the event or one of the members of a complex subject. With `default_subjects` `NONE` a stream
  gets the events of the subjects its receiver added; with `ALL` all but the ones it removed.
- The `verified` member of an add-subject request is ignored.
- Not ported from the Java proof of concept: receiver registrations, the legacy profile (SSE),
  access tokens bound to a certificate or a key (RFC 8705, DPoP), token introspection, subject and
  event mappers, the inactivity timeout, metrics, tracing, signing key rotation, and the
  administration of the outbox beyond reading it.
- **The transmitter plans of the OpenID conformance suite have not been run against it.**
