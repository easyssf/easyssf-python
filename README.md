# easyssf-python

Building blocks for the
[OpenID Shared Signals Framework (SSF)](https://openid.net/specs/openid-sharedsignals-framework-1_0.html)
in Python, for applications that receive security events: a **receiver** library on asyncio that
mounts on any web framework through ASGI or WSGI, and an in-process **test transmitter**.
A FastAPI integration, database stores on SQLAlchemy and an example resource server against
Keycloak are included; Litestar and Flask are next. A port of
[easyssf for Java](https://github.com/easyssf/easyssf), following the layout of
[easyssf-go](https://github.com/easyssf/easyssf-go), [easyssf-dotnet](https://github.com/easyssf/easyssf-dotnet)
and [easyssf-rust](https://github.com/easyssf/easyssf-rust); the five share their test suites, their
database tables and their configuration keys.

**Turn a Python application into an SSF receiver without implementing SET validation, metadata
discovery, PUSH and POLL delivery, stream management and replay protection yourself.** Reacting to
a security event is a function. On FastAPI (`pip install easyssf-receiver-fastapi`), this is a
complete receiver, `uvicorn main:app`:

```python
# main.py
from fastapi import FastAPI

from easyssf.fastapi import push_router_for, receiver_lifespan
from easyssf.receiver import EventContext, Receiver, ReceiverConfig, for_event


async def session_revoked(event: EventContext) -> None:
    subject = event.subject
    ...  # end what you hold for subject.session_id or subject.sub


config = ReceiverConfig.from_mapping(
    {
        "transmitter-issuer": "https://idp.example/realms/demo",
        "expected-audience": "https://my-app.example",
        "push": {"expected-auth-header": "Bearer s3cr3t"},  # what the transmitter was told to send
    }
)
receiver = Receiver(config, handlers=[for_event("CaepSessionRevoked", session_revoked)])
app = FastAPI(lifespan=receiver_lifespan(receiver))  # starts and stops the receiver with the app
app.include_router(push_router_for(receiver))  # POST /ssf/push
```

The same on any other framework: `await receiver.start()` when the application starts,
`await receiver.aclose()` when it stops, and the ASGI app `easyssf.receiver.asgi.push_app(receiver.push_handler)`
(or `easyssf.receiver.wsgi.push_wsgi_app`) mounted at `receiver.push_endpoint_path`.

Version 0.9.0 is at feature parity with [easyssf 0.9.0 for Java](https://github.com/easyssf/easyssf);
the version follows the Java library, and below 1.0 a release may break the API when the
CHANGELOG says so. Python 3.11 or later, Apache-2.0.

## Modules

One `uv` workspace, one `easyssf` namespace:

| Module | Import | Holds |
|---|---|---|
| `easyssf-core` | `easyssf.core` | The vocabulary: SETs (`EventToken`, the `new_set` builder), subjects, delivery methods, stream configuration, transmitter metadata; `easyssf.core.event_types` the event type URIs with aliases; `easyssf.core.caep`, `.risc`, `.scim` the typed events; `easyssf.core.signing` signs SETs (`easyssf-core[signing]`) |
| `easyssf-receiver` | `easyssf.receiver` | The receiver: verification, de-duplication with a lease, push and poll, stream management, typed handlers, token revocation, session termination, metrics; `ReceiverConfig` and `Receiver`, which assembles a receiver from it; `PushHandler`, mounted on any framework with `easyssf.receiver.asgi.push_app` or `easyssf.receiver.wsgi.push_wsgi_app`; `RevocationMiddleware` |
| `easyssf-receiver-fastapi` | `easyssf.fastapi` | The push endpoint as an `APIRouter` (`push_router_for`), the rejection of revoked access tokens as a dependency (`revocation_dependency`) or middleware, the receiver's lifecycle as a lifespan (`receiver_lifespan`), its health as a route (`health_router`), see [FastAPI](#fastapi) |
| [`easyssf-receiver-sqlalchemy`](easyssf-receiver-sqlalchemy/README.md) | `easyssf.sqlalchemy` | The database stores of the receiver on SQLAlchemy 2: processed SETs, revocations and poll acknowledgements in the tables shared with easyssf for Java, Go, .NET and Rust, with their migrations. |
| `easyssf-test` | `easyssf.testing` | `TestTransmitter`: signs SETs, serves metadata and the JWK Set, issues tokens, emulates stream management and the poll endpoint, in-process through the `httpx.AsyncClient` it hands out, no socket involved |
| [`easyssf-transmitter`](easyssf-transmitter/README.md) (not published, experimental) | `easyssf.transmitter` | A minimal transmitter, in memory: metadata, stream management, receiver authentication, signed SETs delivered through an outbox by push and poll. A proof of concept, built and tested with the project, to use the core from the producing side and to test the receiver against; its API may change in any release. |
| `conformance/` (not published) | `easyssf.conformance` | Runs the OpenID conformance suite's SSF receiver test plans against the receiver, with the suite started by testcontainers-python, see [Conformance](#conformance) |

## What it does

- **Verifies a SET** (RFC 8417): signature against the transmitter's JWK Set, `typ`, `iss`, `aud`,
  `jti`, `iat`, `events` and the top-level `sub_id` SSF 1.0 requires. Rejections carry the error
  codes of RFC 8935 (`invalid_request`, `invalid_key`, `invalid_issuer`, `invalid_audience`).
  joserfc checks the signature only; every claim rule is the library's, because a SET has no
  `exp` and a JWT library's claim validation would reject every SET.
- **Caches the JWK Set** and fetches it again when a SET names a key it does not know, rate
  limited so that bogus SETs cannot make the receiver flood the transmitter.
- Accepts only asymmetric signature algorithms, by default `RS256`, `RS384`, `RS512`, `PS256`,
  `PS384`, `PS512`, `ES384` and `ES512`, and RSA keys of at least 2048 bits. The algorithms on
  256-bit elliptic curves (`ES256`, `EdDSA`), which are being deprecated for JOSE, are accepted
  when `set-validation.accepted-algorithms` lists them, with a warning. A `jti` of more than 255
  characters, which the database stores could not keep, is rejected.
- Resolves **subjects** (RFC 9493): every simple format, complex subjects, aliases, the `scim`
  format, and the conventions of early SSF drafts and of Keycloak behind explicit modes.
- Knows the **event types** of SSF, CAEP, RISC and SCIM Events (RFC 9967) by URI and by alias
  (`CaepSessionRevoked`), and lets you register aliases for vendor specific types. The **typed
  handlers** `CaepHandler`, `RiscHandler` and `ScimHandler` dispatch by kind with typed access to
  the payload (`event.credential_type`, `event.reason_admin`, `event.data`).
- **Receives pushed SETs** (RFC 8935): checks the transmitter's `Authorization` header in constant
  time, verifies, **skips SETs it has already processed** (`jti` de-duplication with a lease and
  claim renewal, so a SET another instance is handling is left alone and one abandoned by a crash
  is taken over; the instance that took it over is the one that records and acknowledges it, a
  late instance whose handlers outlived the lease answers `503`), hands verified events to the
  handlers, answers `202`, `400` with an error document, `401`, `413`, `500` or `503`. The handlers run shielded from the request, so a
  transmitter that disconnects does not cancel them, and an exception in one is a failed handler.
  The header is checked before the body is read; with several transmitters every one can have an
  **endpoint of its own** (`push.endpoints`), which knows its header without reading the SET.
- **Polls for SETs** (RFC 8936): short or long polling, acknowledgements and error reports ride on
  the next request and wait in a `PollAckStore` until it succeeded, invalid SETs are reported with
  their error code, `Retry-After` and `429` are honoured, the acknowledgements owed are flushed on
  shutdown, batch after batch. An answer that is not a poll response (no `sets` object, RFC 8936,
  section 2.3) fails the poll instead of passing for "no SETs", unless
  `poll.allow-empty-response` says otherwise.
- **Discovers the transmitter** from its `.well-known/ssf-configuration`, at the SSF location and
  at the one OpenID providers tend to use, and holds its issuer and endpoints to `https` unless a
  loopback address or `allow-insecure-http` says otherwise.
- **Manages its stream** (SSF 1.0, section 8.1): looks a stream up by id, or reuses, updates or
  creates the stream it wants, in the background with retries, learns the audience of the SETs
  and the poll endpoint from it, refuses every stream the transmitter returns with another issuer,
  validates **verification events** by stream and state, and deletes the stream on shutdown when
  asked. The management and poll endpoints are called with a fixed token or one obtained with the
  **client credentials grant**, renewed ahead of its expiry and after a `401`. The client
  authenticates with its secret, with a JWT it signs (`private_key_jwt`), with a JWT of its
  platform (a Kubernetes service account token, say) or with its TLS client certificate (RFC
  8705), see [Authenticating without a secret](#authenticating-without-a-secret).
- **Revokes access tokens and sessions**: `session-revoked` events fill a `TokenRevocationStore`;
  `RevocationMiddleware` (ASGI) and `reject_if_revoked` reject tokens with that `sid` or that
  `sub` issued up to the event. A `SessionTerminator` ends server-side sessions as the event
  arrives; `subject_matches_within` tells which sessions belong to the subject of an event, `scim`
  subjects included. Both act **only within the issuers the transmitter of the event is
  responsible for**, see [The issuers of a transmitter](#the-issuers-of-a-transmitter).
- **Shares its state between instances** through the store protocols `JtiDedupStore`,
  `TokenRevocationStore` and `PollAckStore`: in memory by default, in the tables of the Java
  library with [`easyssf-receiver-sqlalchemy`](easyssf-receiver-sqlalchemy), so that a SET pushed
  to one instance is handled once and acknowledged by whichever instance polls next.
- Records **metrics** through the `Metrics` protocol under the Java names and reports its
  **health** per transmitter: metadata resolved, stream registered, last poll.

## Getting started

```sh
uv add easyssf-receiver            # or: pip install easyssf-receiver
```

The configuration keys are those of the Spring Boot starter and the .NET options, in kebab-case
(snake_case is accepted too), under `easyssf.receiver`; `ReceiverConfig.from_mapping` reads them
from any mapping, a parsed YAML, TOML or JSON file, with durations as `"30s"` or `"24h"`. A key
the receiver does not know is a configuration error that names the key it resembles (a typo in
`push.expected-auth-header` would otherwise leave the push endpoint without the header it
expects); `from_mapping(..., strict=False)` ignores unknown keys, as the Spring Boot, .NET and Go
bindings do:

```yaml
easyssf:
  receiver:
    transmitter-issuer: https://idp.example/realms/demo   # required
    expected-audience: https://my-app.example             # or let the receiver register the stream
    push:
      expected-auth-header: "Bearer ${SSF_PUSH_SECRET}"   # recommended
```

```python
import yaml
from easyssf.receiver import Receiver, ReceiverConfig, TokenClaims, for_event
from easyssf.receiver.asgi import push_app
from easyssf.receiver.revocation import RevocationMiddleware

with open("application.yaml") as file:
    config = ReceiverConfig.from_mapping(yaml.safe_load(file)["easyssf"]["receiver"])

receiver = Receiver(config, handlers=[for_event("CaepCredentialChange", credentials_changed)])
# the configuration is validated, every failure at once (ConfigurationError)

await receiver.start()  # registers the stream, starts polling
...
await receiver.aclose()  # stops (sends the acknowledgements it owes) and closes its own HTTP client

push = push_app(receiver.push_handler)  # an ASGI app for POST /ssf/push


# after the middleware that validates the access token and leaves its claims on the scope
def token_claims(scope):
    claims = scope.get("jwt_claims")
    return (
        TokenClaims(
            issuer=claims["iss"],
            subject=claims["sub"],
            session_id=claims.get("sid", ""),
            issued_at=datetime.fromtimestamp(claims["iat"], tz=UTC),
        )
        if claims
        else None
    )


api = RevocationMiddleware(api, receiver.token_revocation_store, token_claims)
health = await receiver.health()  # HEALTHY, DEGRADED or UNHEALTHY, per transmitter
```

`Receiver` is also an async context manager (`async with receiver:` starts it and closes it on
exit). `stop()` ends the background work and leaves the receiver ready for another `start()`;
`aclose()` stops it and closes the `httpx.AsyncClient` it made for itself (a client given as
`http_client=` is yours and stays open), after which it cannot start again. When a transmitter
fails to start, the ones started before it are stopped again and `start()` can be tried again. The
handlers may be `async def` or plain functions (which run in a worker thread), or objects with an
`async handle(context)` method; `for_event` filters by event type, alias or URI.

`context.events()` gives the events of a SET as the types of their families (`caep.Event`,
`risc.Event`, `scim.Event`, `StreamEvent` for the events about the stream itself, `GenericEvent`
for a type the library has no model of); each knows its `event_type`, `alias`, `payload` and
`initiator`. `context.events(caep.Event)` gives those of one class, and
`for_events(caep.Event, on_caep)` is a handler that calls `on_caep(event, context)` for each
event of that class.

To poll instead of being pushed to, and to let the receiver register its own stream:

```yaml
easyssf:
  receiver:
    transmitter-issuer: https://idp.example/realms/demo
    delivery-method: poll
    stream:
      management: receiver
      events-requested: [CaepSessionRevoked, CaepCredentialChange]
    poll:
      long-polling: true
    oauth2:
      token-uri: https://idp.example/realms/demo/protocol/openid-connect/token
      client-id: my-app
      client-secret: "..."
```

The audience of the stream is learned from the registration, so `expected-audience` is not needed;
until the stream is registered, SETs are left for redelivery (`503`). Several transmitters go under
`easyssf.receiver.transmitters.<name>`, each with the same settings; the one at `easyssf.receiver`
is named `default`, and the push endpoint authenticates each by its own header.
`transmitter_customizers=` replaces parts of any transmitter before it is assembled.

### A push endpoint per transmitter

The shared endpoint of a receiver with several transmitters has to read the SET before it knows
whose `Authorization` header to expect. `easyssf.receiver.push.endpoints: per-transmitter` gives
every transmitter that delivers by push an endpoint at the endpoint path followed by its name,
`/ssf/push/default` and `/ssf/push/<name>`; `both` keeps the shared endpoint as well, and `shared`,
the default, changes nothing. `Receiver.push_endpoints` are the endpoints the setting asks for, by
their path:

```python
from easyssf.receiver.asgi import push_endpoints_app

push = push_endpoints_app(receiver.push_endpoints)  # POST /ssf/push and /ssf/push/<name>, 404 otherwise
app.mount(receiver.push_endpoint_path, push)  # Starlette; or serve it at the root
```

`push_router_for(receiver)` of `easyssf-receiver-fastapi` adds a route for each, and
`easyssf.receiver.wsgi.push_endpoints_wsgi_app` serves them over WSGI. The endpoint of a
transmitter checks the `expected-auth-header` of that transmitter before it reads the body and
rejects a valid SET of another transmitter of the receiver with `invalid_issuer`; a name that is
not the one of a transmitter that pushes is answered with `404`. `Receiver.push_handler_for(name)`
is the endpoint of one transmitter, to mount it elsewhere, and `PushHandler.authenticate_for` and
`handle_for` are what a framework adapter calls.

### The issuers of a transmitter

A transmitter is responsible for its own issuer, the `iss` of its SETs: the two ready-made
handlers only act on the sessions and tokens of that issuer, ignore an event whose subject names
another, with a warning, and hand the issuers to the `SessionTerminator` for the subjects that
name none (an email address, a session identifier). The signature of a SET proves who sent it,
not that the sender is responsible for the subject, which matters as soon as a receiver has more
than one transmitter, the identity providers of the tenants of an application for instance. If a
transmitter is not the issuer of the tokens and sessions, an SSF service next to the identity
provider say, tell the receiver which issuers it is responsible for besides its own:

```yaml
easyssf:
  receiver:
    transmitter-issuer: https://ssf.example
    subject-issuers: [https://idp.example/realms/demo]
```

Without that, its events are ignored. Your own handlers find the issuers in
`context.subject_issuers` and ask `context.is_subject_issuer(issuer)`; a receiver assembled by
hand sets `ProcessorOptions.subject_issuers`.

### Authenticating without a secret

`easyssf.receiver.oauth2.client-authentication-method` says how the receiver authenticates at the
token endpoint: `client_secret_basic` (the default) or `client_secret_post` with
`oauth2.client-secret`, or without a secret:

```yaml
oauth2:
  token-uri: https://idp.example/realms/demo/protocol/openid-connect/token
  client-id: my-app
  client-authentication-method: private-key-jwt   # RFC 7523
  private-key-jwt:
    private-key: file:/etc/ssf/receiver.key        # RSA or EC, PEM; a path or the PEM content
    # private-key-password: "..."                  # if the key is encrypted
    key-id: receiver-key                           # optional kid
    # algorithm: PS256                             # default RS256, or ES256/ES384/ES512 by the curve
    # audience: https://idp.example/realms/demo    # default the token endpoint
```

- **`private-key-jwt`** (`private_key_jwt`, OpenID Connect Core 1.0, section 9; RFC 7523): every
  token request carries a new JWT signed with the key of the receiver, valid for a minute. A key
  of the curve P-256 is used with a warning, as `ES256` is being deprecated. In code:
  `ClientCredentialsTokenProvider.with_private_key_jwt`, with `load_private_key` for the key.
- **`client-assertion`**: a JWT the platform issues for the workload, such as the projected
  service account token of a Kubernetes pod, read from `oauth2.client-assertion.file` with every
  token request, or provided by the `client_assertion_provider=` given to `Receiver`, a
  `ClientAssertionProvider` or a sync or async function. `client-id` is optional. In code:
  `ClientCredentialsTokenProvider.with_client_assertion` with a `FileClientAssertionProvider`.
- **`tls-client-auth`** (`tls_client_auth` and `self_signed_tls_client_auth`, RFC 8705): the
  client certificate authenticates, the token request names the client with `client_id`. The
  certificate is the one of the `httpx.AsyncClient` given as `http_client=`
  (`httpx.AsyncClient(verify=context)` with an `ssl.SSLContext` that has the certificate,
  `load_cert_chain`); there is no setting for it, as Python has no counterpart of Spring's SSL
  bundles. The same client calls the transmitter, so certificate-bound access tokens (RFC 8705,
  section 3) work at the stream management and poll endpoints. In code:
  `ClientCredentialsTokenProvider.with_tls_client_authentication`.

Every setting, with its default, is listed in [Configuration](#configuration) below and
documented on `ReceiverConfig` and its sub-dataclasses; the keys are those of the Java starter,
the Go, .NET and Rust ports. The HTTP timeout of `easyssf.receiver.http.timeout` applies per call,
so that a long poll can wait longer; a timeout on the `httpx.AsyncClient` passed as `http_client=`
caps every call. A response body larger than `easyssf.receiver.http.max-response-size` (4MB by
default) is not buffered: the call fails with `ResponseTooLargeError`, as if the transmitter were
unavailable, and is not tried again.

A management, metadata or JWK Set call that fails with a connection error or a `408`, `429`,
`500`, `502`, `503` or `504` is tried again, twice by default, after a quarter of a second
doubling up to five seconds or the `Retry-After` the transmitter sends
(`easyssf.receiver.http.retry.max-retries`, `initial-backoff`, `max-backoff`; `max-retries: 0`
turns it off). Poll requests are not retried: the poller has its interval and pauses on
`Retry-After`. The stream registrar keeps retrying a failed registration regardless.

Every endpoint of a transmitter, configured or taken from its metadata or stream, must use
`https`, or `http` on loopback (`allow-insecure-http` lifts that, for development only); the poll
endpoint is checked before every request that carries the access token, also the one that flushes
the acknowledgements on shutdown. A
redirect is followed only within the origin of the request, the same scheme, host and port, and
only to a scheme the policy allows: an `https` endpoint cannot send the receiver's token to
`http`, to another host or to another port.

Every call to a transmitter goes through an `Authorizer`: the bearer token of its
`TokenProvider`, and the headers of `easyssf.receiver.headers` (an API key, a tenant), which are
sent with every call including those for metadata and keys. For headers on particular endpoints
only, or anything else a transmitter wants, compose `StaticHeaders`, `EndpointHeaders` and your
own `AuthorizerFunc` with `Authorizers` and give the result to the `StreamClient` and `Poller` of
a transmitter in a customizer.

### Configuration

Every setting of `easyssf.receiver`, with its default, as `ReceiverConfig.from_mapping` reads it
(kebab-case as shown, snake_case is accepted too; durations as `"30s"`, `"1h30m"` or a number of
seconds; data sizes as `"4MB"`, `"512KB"` or a number of bytes, the units binary multiples as in
Spring's `DataSize`). The settings of a transmitter, from `transmitter-issuer` to `push`, repeat under
`transmitters.<name>` for each further transmitter; the one at the root is named `default`.
Lists (`events-requested`, `accepted-algorithms`, `understood-subject-members`,
`session-event-types`, `user-event-types`) mean their default while empty, as in the other
ports. `ReceiverConfig.validate()` reports every failure at once with its key.

| Setting | Default | |
|---|---|---|
| `enabled` | `true` | Switches the receiver off entirely when `false`: `Receiver(...)` raises `ReceiverDisabledError`. |
| `transmitter-issuer` | | Issuer of the transmitter, must match `iss` of every SET. An `https` URL without query or fragment; `http` only on loopback addresses or with `allow-insecure-http`. Required unless transmitters are configured by name. |
| `transmitter-metadata-url` | derived | By default `<host>/.well-known/ssf-configuration<issuer-path>` (SSF 1.0, section 7.2), falling back to `<issuer>/.well-known/ssf-configuration`. |
| `transmitter-jwks-url` | from metadata | Skips metadata discovery for the keys when set. |
| `allow-insecure-http` | `false` | Accepts `http` for the transmitter issuer and the endpoints it publishes on any host, with a warning on startup. For development only. |
| `subject-issuers` | | Issuers the transmitter is responsible for besides its own: its events only take effect on the sessions and access tokens of users of these issuers. To set when the transmitter is not the identity provider that issues the tokens, see [The issuers of a transmitter](#the-issuers-of-a-transmitter). |
| `expected-audience` | | Every SET must contain it in `aud`. Without it, the audience of the stream the receiver registers or looks up is used, and SETs that arrive before the stream is known are left for redelivery (503). Without either the receiver refuses to start, unless `set-validation.allow-any-audience` is set. |
| `delivery-method` | `push` | `push` or `poll`. |
| `transmitter-access-token` | | Static access token for stream management and polling. |
| `headers.<name>` | | Headers sent with every call to the transmitter, metadata and keys included (an API key, a tenant). |
| `oauth2.token-uri` | | Token endpoint for the client credentials grant. |
| `oauth2.client-id` / `client-secret` | | No secret with `tls-client-auth`, `private-key-jwt` and `client-assertion`; `client-id` is optional with `client-assertion`. |
| `oauth2.scopes` | | |
| `oauth2.client-authentication-method` | `client_secret_basic` | `client_secret_basic`, `client_secret_post`, `private-key-jwt`, `client-assertion` or `tls-client-auth`, see [Authenticating without a secret](#authenticating-without-a-secret). The names are accepted with `-` or `_`. |
| `oauth2.private-key-jwt.private-key` | | The RSA or EC private key the client assertion is signed with, PEM: its location (`file:/etc/ssf/receiver.key` or a plain path) or the PEM content. Required with `private-key-jwt`. |
| `oauth2.private-key-jwt.private-key-password` | | The password of the key, if it is encrypted. |
| `oauth2.private-key-jwt.key-id` | | The `kid` of the client assertion; none is sent when not set. |
| `oauth2.private-key-jwt.certificate` | | The certificate of the private key in PEM format, its location or the content, for an authorization server that finds the key of the client by its certificate, Microsoft Entra ID for instance: the JWT names it in its `x5t#S256` header (RFC 7515, section 4.1.8), next to the `kid` if one is set. With `algorithm: PS256` that is what Entra documents for its certificate credentials. A certificate that is not the one of the private key fails the start. Not yet tried against an Entra tenant. |
| `oauth2.private-key-jwt.algorithm` | by the key | `RS256` for an RSA key (or `RS384`, `RS512`, `PS256`, `PS384`, `PS512`), `ES256`, `ES384` or `ES512` by the curve of an EC key. |
| `oauth2.private-key-jwt.audience` | the token endpoint | The `aud` of the client assertion, for an authorization server that expects its issuer there. |
| `oauth2.client-assertion.file` | | The file with the JWT of the platform, read for every token request; without it the `client_assertion_provider=` given to `Receiver` provides the JWT. |
| `oauth2.expiry-safety-window` | `30s` | How long before its expiry an access token is renewed, at most a quarter of its lifetime. |
| `oauth2.additional-parameters.<name>` | | Form parameters sent with the token request in addition to the grant. |
| `stream.management` | `none` | `receiver` makes the application create or update its stream on startup. |
| `stream.id` | | Stream created at the transmitter, looked up on startup. |
| `stream.events-requested` | `CaepSessionRevoked`, `CaepCredentialChange` | For a stream managed by the receiver: event types by alias or URI, and the name of a family for all its event types (`caep`, `risc`, `scim`, or one of `event-families` that names event types). |
| `stream.description` | | For a stream managed by the receiver. |
| `stream.delete-on-shutdown` | `false` | For a stream managed by the receiver. |
| `poll.endpoint-url` | from the stream | |
| `poll.auto-startup` | `true` | Otherwise the application polls by calling `Poller.poll_now()`. |
| `poll.interval` | `10s` | |
| `poll.initial-delay` | `0s` | |
| `poll.max-events` | `100` | SETs per request. |
| `poll.long-polling` | `false` | Keep one request outstanding that the transmitter holds until SETs are available, instead of polling every `interval`. |
| `poll.long-polling-hold` | `30s` | How long the transmitter holds a long poll request, agreed with it; the request waits that long plus a margin. |
| `poll.allow-empty-response` | `false` | Takes a poll response with an empty body or without `sets` for one without SETs, for a transmitter that answers that way against RFC 8936, section 2.3; such an answer fails the poll otherwise. |
| `poll.rate-limit.fallback-backoff` | `0s` | Pause after a `429` without `Retry-After`; `0s` means the next poll comes at the regular interval. |
| `poll.rate-limit.max-backoff` | `5m` | Longest pause a `Retry-After` header or the fallback can cause. |
| `set-validation.accepted-algorithms` | `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES384`, `ES512` | JWS algorithms accepted for SETs; asymmetric ones only (`RS*`, `PS*`, `ES*`, `EdDSA`). `ES256` and `EdDSA`, on 256-bit elliptic curves, are being deprecated for JOSE and accepted only when listed, with a warning. |
| `set-validation.min-rsa-key-size` | `2048` | `0` disables the check; `3072` where the transmitter signs with such a key. |
| `set-validation.require-type-header` | `true` | Requires `typ: secevent+jwt`. |
| `set-validation.subject-compatibility` | `strict` | Requires the top-level `sub_id` claim of SSF 1.0. `legacy` accepts SETs of transmitters following earlier drafts, which put the subject into the event. |
| `set-validation.clock-skew` | `1m` | Tolerance for `iat` in the future. |
| `set-validation.allow-any-audience` | `false` | Accepts SETs with any `aud` when no audience is configured or known from a stream. For a transmitter that sends no `aud` only; with it the receiver also accepts SETs the transmitter issued for other receivers. |
| `set-validation.max-age` | `0` | How long ago a SET may have been issued (`iat`) whose events `event-max-age` says nothing of; `0` for any age. RFC 8417 does not limit the age of a SET and a transmitter delivers one again with the `iat` it had, so a limit has to be longer than the transmitter keeps trying. No clock skew is added. A SET that is too old is rejected as `invalid_request`. |
| `set-validation.event-max-age.<name>` | | The same by event type (alias or URI, the alias in any case), by what the URIs of some event types start with (a name that begins with a scheme and ends with `/` or `:`, `urn:example:events:`) or by family (`caep`, `risc`, `scim`, `ssf`, or one of `event-families`). An event type comes before a namespace, the longest first, that before its family, that before `max-age`; of several events in one SET the shortest age holds. A name that is none of these fails the start. |
| `push.endpoint-path` | `/ssf/push` | Where the application mounts the push endpoint (`Receiver.push_endpoint_path`). At `easyssf.receiver.push` only. |
| `push.endpoints` | `shared` | `shared`: one endpoint for all transmitters; `per-transmitter`: one for each at the endpoint path followed by its name; `both`. See [A push endpoint per transmitter](#a-push-endpoint-per-transmitter). At `easyssf.receiver.push` only. |
| `push.expected-auth-header` | | Exact `Authorization` header value the transmitter must send. |
| `push.delivery-endpoint-url` | | How the transmitter reaches the push endpoint, for a stream managed by the receiver. |
| `understood-subject-members` | `user, session, device, application, tenant, org_unit, group` | The members of a complex subject the application interprets; a SET with a member the transmitter declared critical that is not listed is rejected. |
| `event-families.<name>` | | Families of event types of the application, or of a profile that is still a draft, by their name. `.namespace` is what the URIs of its event types begin with, ending in `/` or `:`; `.event-types` are its event types, each by what follows the namespace (`workload-disabled`), which get an alias, the name of the family and their own in Pascal case (`WiseWorkloadDisabled`). The namespace alone may be the value of the family: `wise: https://schemas.openid.net/secevent/wise/event-type/`. A family is named where `caep` or `risc` can be: in `set-validation.event-max-age.wise`, and for all its event types in `stream.events-requested`. A name or a namespace that another family has, and an alias that is taken, fail the start, and a name is a family or an alias of an event type, never both, whatever its case. Families and aliases are kept once for a process: what a receiver registers is there for a transmitter in the same application as well. In code: `EventFamily.register(name, namespace).register_event_types(...)`. |
| `event-aliases.<alias>` | | Aliases for event type URIs, e.g. `AcmeLogin: https://events.acme.example/login`, usable wherever an event type is named. Registered only after the whole configuration passed validation. |
| `event-actions.<event>` | `CaepSessionRevoked: terminate-session`, `CaepCredentialChange: logout-user` | What an event does. To the local sessions of an application that gave the receiver a `session_terminator=`: `terminate-session` (the session it names, or all sessions of the user if it names none), `logout-user` (the session it names, if any, and all sessions of the user), `require-authentication` (the login is taken out of the session, which stays, where the terminator has `require_authentication`; the session is ended otherwise). In any application: `log` (logged with its subject), `ignore`, or the name of an `EventAction` given as `Receiver(event_actions=...)`. An action for sessions that the configuration maps an event to is not applied where there is no session terminator, and a warning says so at the start. An action says what the mapping does and nothing of the other handlers: tokens are revoked on `CaepSessionRevoked` whatever the event is mapped to. Entries add to the defaults. The event is named by its alias or URI; an alias is found whatever its case is, so a key read from an environment variable (`caepsessionrevoked: ignore`) works, and such an entry goes before one that writes the alias as it is. A key that is no event type and an action nobody has fail the start. |
| `http.timeout` | `5s` | Timeout per call to the transmitter; a long poll waits its hold time plus a margin regardless. |
| `http.user-agent` | | `User-Agent` header for calls to the transmitter. |
| `http.max-response-size` | `4MB` | Largest response body accepted from the transmitter (metadata, JWK Set, token, stream configurations, poll responses); a larger one fails the call as if the transmitter were unavailable. |
| `http.retry.max-retries` | `2` | Retries of a management, metadata or JWK Set call that failed with a connection error or a `408`, `429`, `500`, `502`, `503` or `504`; `0` turns them off. Poll requests are never retried. |
| `http.retry.initial-backoff` | `250ms` | Pause before the first retry, doubling up to `max-backoff` or the `Retry-After` the transmitter sends. |
| `http.retry.max-backoff` | `5s` | |
| `dedup.enabled` | `true` | |
| `dedup.capacity` | `10000` | Size of the in-memory `jti` store. |
| `dedup.lease` | `1m` | How long a SET counts as being handled by the instance that claimed it without renewing the claim, which it does every third of this time while its handlers run. |
| `dedup.retention` | `168h` | How long a database store remembers a processed SET. |
| `revocation.enabled` | `true` | Record revocations and reject tokens of revoked sessions and users. |
| `revocation.session-event-types` | `CaepSessionRevoked` | Events that revoke the session they name, or the user if they name none. |
| `revocation.user-event-types` | | Events that revoke all tokens of the user they name issued up to the event, also when the subject names a session as well (a subject that only names a session revokes that); `CaepCredentialChange` or `RiscAccountDisabled` for instance. |
| `revocation.ttl` | `24h` | How long a revocation is remembered; at least the longest access token or cookie lifetime, or a revoked token is accepted again once the revocation is forgotten. |
| `session-termination.enabled` | `true` | End server-side sessions through the `session_terminator=` given to `Receiver`. |
| `session-termination.session-event-types` | | Deprecated, removed in 0.11.0: use `event-actions`. Events that terminate the session (or user sessions) of their subject; if set, it replaces the events mapped to `terminate-session`. An event that logs the user out, by `user-event-types` or by its default (`CaepCredentialChange`), keeps doing that. |
| `session-termination.user-event-types` | | Deprecated, removed in 0.11.0: use `event-actions`. Events that terminate all sessions of their subject's user; if set, it replaces the events mapped to `logout-user`. |
| `session-termination.scim-attribute-claims.<attribute>` | `externalId: sub`, `id: sub`, `userName: preferred_username` | Attributes of the `scim` subject of a SCIM Event and the claim of the logged-in user each is compared with. |
| `data.enabled` | `true` | Keep the state in the database where the application uses the database stores ([`easyssf-receiver-sqlalchemy`](easyssf-receiver-sqlalchemy)); `false` keeps it in memory although they were added. |
| `data.initialize-schema` | `embedded` | When the tables are created and brought to the schema of the release by its numbered migrations: `embedded` for an embedded database (SQLite) only, `always` or `never`. With `never` the start fails if a table is missing or behind. |
| `data.table-prefix` | `EASYSSF_` | Prefix of the table names. |
| `data.cleanup-interval` | `15m` | How often expired rows are purged; `0s` turns it off. |
| `data.ack-retention` | `168h` | How long the database store keeps a poll acknowledgement no request managed to deliver. |
| `data.ack-delete-batch-size` | `100` | How many delivered acknowledgements one `DELETE` of the database store removes at once. |

### FastAPI

`easyssf-receiver-fastapi` adds the idiomatic pieces: the receiver starts and stops with the
application, the push endpoint is a router, and a dependency rejects the access tokens of revoked
sessions and users after the one that validated them.

```python
from fastapi import Depends, FastAPI, Request
from easyssf.fastapi import health_router, push_router_for, receiver_lifespan, revocation_dependency
from easyssf.receiver import TokenClaims

receiver = Receiver(config, handlers=[audit])
app = FastAPI(lifespan=receiver_lifespan(receiver))  # start() on startup, stop() on shutdown
app.include_router(push_router_for(receiver))  # POST easyssf.receiver.push.endpoint-path, see push.endpoints
app.include_router(health_router(receiver))  # GET /health, 503 when unhealthy


def token_claims(request: Request) -> TokenClaims | None:  # what your authentication left on the request
    token = getattr(request.state, "access_token", None)
    return token.token_claims() if token else None


reject_revoked = revocation_dependency(receiver.token_revocation_store, token_claims)


@app.get("/api/me", dependencies=[Depends(require_access_token), Depends(reject_revoked)])
async def me(request: Request) -> dict[str, str]: ...
```

A revoked token is answered with `401` and `WWW-Authenticate: Bearer error="invalid_token",
error_description="The token was revoked"`, a failing store with `503`. For the whole
application, `app.add_middleware(RevocationMiddleware, store=..., extract=...)` does the same
from the ASGI scope. See [`easyssf-receiver-fastapi/README.md`](easyssf-receiver-fastapi/README.md).

### Any framework

`PushHandler.handle(authorization_header, body)` returns a `PushResponse` with a status and an
optional JSON body. The processing is shielded from the request's cancellation, so a transmitter
that disconnects does not cancel the handlers:

```python
authorization = request.headers.get("authorization")
refused = receiver.push_handler.authenticate(authorization)
if refused is not None:
    ...  # send refused.status and refused.body without reading the body of the request
response = await receiver.push_handler.handle(authorization, await request.body())
# send response.status and, if not None, response.body as application/json with Content-Language: en
```

`authenticate` is optional, `handle` checks the header as well: called before the body is read, it
keeps a caller without the expected header from making the endpoint read up to 256 KiB.

`easyssf.receiver.asgi.push_app` and `easyssf.receiver.wsgi.push_wsgi_app` do exactly that as a
raw ASGI or WSGI application. Assembling the parts by hand reads like the plain Java section of
the Java README: a `JwtVerifier` over a `JwkSetSource`, a `Processor` with a `JtiDedupStore` and
handlers, a `PushHandler` over the processor, a `StreamClient` with a `StreamRegistrar`, a
`Poller`; see `easyssf-receiver/tests/test_processor.py`, `test_stream.py` and `test_poll.py`.

### Typed handlers

```python
from easyssf.core import caep
from easyssf.receiver import CaepHandler, EventContext, caep_handler


class StepUp(CaepHandler):
    async def on_assurance_level_change(self, event: caep.Event, context: EventContext) -> None:
        if event.change_direction == "decrease":
            ...  # require a step-up for context.subject.sub to event.current_level


receiver = Receiver(config, handlers=[caep_handler(StepUp())])
```

`risc_handler` and `scim_handler` do the same for RISC 1.0 and SCIM Events; a handler that also
defines `on_caep_event` (`on_risc_event`, `on_scim_event`) sees every event of its family first and
dispatches with `dispatch_caep_event` when it wants to.

### Ending sessions

An application whose sessions are not access tokens (an OIDC client with a session cookie) gives
the receiver a `SessionTerminator` over its session store; `subject_matches_within` compares the
subject of an event with the claims of the ID token a user logged in with, among the sessions of
users of the issuers the transmitter of the event is responsible for:

```python
from easyssf.receiver import subject_matches_within


async def terminate_sessions(subject, issuers):
    ended = 0
    for session_id, session in sessions.items():
        if subject_matches_within(subject, session.id_token_claims, session.username, issuers=issuers):
            sessions.end(session_id)
            ended += 1
    return ended


receiver = Receiver(config, session_terminator=terminate_sessions)
```

The `issuers` are those of [the transmitter of the event](#the-issuers-of-a-transmitter). An event
whose subject names another issuer does not reach the terminator; for the subjects that name none
(an email address, a session or opaque identifier, a `scim` resource) `subject_matches_within`
only matches claims whose `iss` is one of them, so a session of a login that does not tell its
issuer is not ended. Pass them on: with `subject_matches`, which matches whatever the issuer, a
transmitter ends the sessions of the users of another identity provider. A terminator that takes
the subject only, as before 0.9.0, is refused with a `TypeError` when the receiver is built.

`easyssf.receiver.event-actions` says which events do what to the sessions: by default
`CaepSessionRevoked` ends the session named (`terminate-session`) and `CaepCredentialChange` the
session named, if any, and all sessions of the user (`logout-user`), for which the terminator is
called twice. `require-authentication` takes the login out of a session and keeps the session: a
terminator that also has `async require_authentication(subject, issuers)`
(`SessionReauthenticator`) is asked to, one that has not ends the session, so that nobody stays
logged in who should not. `easyssf.receiver.session-termination` says how a `scim` subject is
matched (`externalId` and `id` with `sub`, `userName` with `preferred_username` by default).

An action of your own is an object with a `name` and `apply(event, context)`, sync or async,
given as `Receiver(event_actions=[...])` and mapped by its name; one with the name of an action
of the receiver replaces it:

```python
class LockAccount:
    name = "lock-account"

    async def apply(self, event, context):
        await accounts.lock(context.subject_for(event.event_type))


receiver = Receiver(config, event_actions=[LockAccount()])  # event-actions: {RiscAccountDisabled: lock-account}
```

### Sharing state between instances

A SET is pushed to one instance of an application. The receiver keeps the processed SETs, the
revocations and the acknowledgements a poller owes in the `JtiDedupStore`, `TokenRevocationStore`
and `PollAckStore` it is given (`dedup_store=`, `revocation_store=`, `poll_ack_store=`), in memory
by default. [`easyssf-receiver-sqlalchemy`](easyssf-receiver-sqlalchemy) keeps them in the
database of the application, in the tables of the Java library (`EASYSSF_PROCESSED_SET`,
`EASYSSF_REVOCATION`, `EASYSSF_POLL_ACK`), so that a SET pushed to one instance is handled once
and acknowledged by whichever instance polls next:

```python
from easyssf.sqlalchemy import Stores

stores = Stores(engine, config)  # an Engine or AsyncEngine of SQLAlchemy 2
await stores.prepare_tables()  # checks or migrates the tables, per data.*
receiver = Receiver(config, **stores.receiver_arguments())
async with stores.cleanup(), receiver:
    ...
```

SQLite, PostgreSQL, MySQL, MariaDB, Oracle Database and Microsoft SQL Server are tested; see its
[README](easyssf-receiver-sqlalchemy/README.md) for the tables, their migrations and why
identifiers have to be compared exactly. A store that cannot keep every issuer says so when the
receiver starts (`StorableIssuerChecker`).

Several Uvicorn or Gunicorn workers (`uvicorn --workers 4`, `gunicorn -k uvicorn.workers.UvicornWorker`)
are several instances: each process builds its own `Receiver`, and the in-memory stores are not
shared between them. What that means, per feature:

- **Push.** The transmitter's request reaches one worker, which verifies and handles the SET. A
  redelivery may reach another worker, whose in-memory `JtiDedupStore` does not know the `jti`:
  the handlers run again. Handlers are idempotent for this reason; a shared store makes the
  second delivery a no-op.
- **Revocation.** A `TokenRevocationStore` in memory revokes tokens only on the worker that
  received the SET; the other workers keep accepting them. Share the store, or run one worker, when
  revocation matters.
- **Stream registration.** Every worker runs a `StreamRegistrar`. With `stream.management: receiver`
  each looks the stream up by the receiver's audience and finds the one the first worker
  registered, so one stream results; `delete-on-shutdown` then deletes it when the first worker
  stops. Prefer a stream managed on the transmitter (`stream.management: transmitter`) with several
  workers, or let one process own the stream.
- **Polling.** Every worker polls the same stream. The transmitter hands a SET to one poll request,
  so each SET is handled once, but the acknowledgements and the de-duplication of redeliveries
  live in the worker that polled. With in-memory stores, run the poller in one process (a
  dedicated worker, or a separate process that only polls) or share the `PollAckStore` and
  `JtiDedupStore`.

The simplest robust layouts are one worker per host behind a load balancer with shared stores, or
a single process that polls next to the web workers that serve the push endpoint.

## Testing your receiver

`easyssf.testing.TestTransmitter` signs SETs, serves its metadata and JWK Set, hands out access
tokens and emulates the stream management and poll endpoints, all in-process through the
`httpx.AsyncClient` it hands out: give it to the receiver as its HTTP client, no socket is involved.

```python
from easyssf.core.subjects import complex_subject, iss_sub, opaque
from easyssf.testing import TestTransmitter, eventually

transmitter = TestTransmitter()
receiver = Receiver(config_for(transmitter.issuer), http_client=transmitter.client)
encoded_set = transmitter.set(
    "CaepSessionRevoked", complex_subject(iss_sub(transmitter.issuer, "alice"), opaque("session-1"))
)
# POST encoded_set to /ssf/push, or transmitter.queue_set(encoded_set) for a polling receiver
await eventually(lambda: len(transmitter.acknowledged_sets) == 1, timeout=5, what="the acknowledgement")
```

`transmitter.set_available(False)` simulates an outage, `transmitter.expire_access_tokens()` a
rejected token, `transmitter.set_long_poll_hold(delta)` a transmitter that holds long polls,
`client_for(a, b)` routes to several transmitters, `generate_key(1024, "weak")` makes keys a
receiver has to reject, `sign` and `sign_with` sign claims with any key and algorithm, `unsigned`
makes an `alg: none` token. `transmitter.publish_jwks` publishes keys of any type, for a
transmitter that does not sign with RSA, and `transmitter.push_authorization_header(stream_id)`
returns the `Authorization` header the receiver set for a stream, which the stream configurations
the transmitter returns do not contain.

The client authenticates with `CLIENT_SECRET` by default. For a receiver that authenticates
without a secret, `transmitter.require_private_key_jwt(public_key)` makes the token endpoint
verify a signed assertion (`private_key_jwt`), and
`transmitter.require_client_assertion(issuer, subject, issuer_key)` one that a platform issued,
such as a Kubernetes service account token, which `transmitter.sign_client_assertion` makes.
Mutual TLS needs a handshake, which the in-process client does not have: serve the transmitter
over TLS on a loopback port and name the certificate of the client:

```python
from easyssf.testing import TestTransmitter, new_tls_identity

transmitter = TestTransmitter()
client_identity = new_tls_identity("receiver")
transmitter.require_client_certificate(client_identity)
async with await transmitter.start_tls(new_tls_identity("transmitter", transmitter.host), client_identity) as server:
    receiver = Receiver(config, http_client=server.client(client_identity))  # presents the certificate
```

The transmitter keeps its issuer, issues its token to that certificate only and accepts the token
at the stream management and poll endpoints only with it (RFC 8705, sections 2 and 3).
`transmitter.client_authentication_failures()` tells why a client was refused.

A SET of your own is built with `new_set` and signed with `easyssf.core.signing`, which the test
transmitter uses too (`transmitter.signer`):

```python
from easyssf.core import caep, new_set
from easyssf.core.signing import Signer

claims = (
    new_set(issuer)
    .audience("https://app.example")
    .subject(complex_subject(iss_sub(issuer, "alice"), opaque("session-1")))
    .event(
        "CaepSessionRevoked",
        caep.new_payload().event_timestamp(datetime.now(tz=UTC)).initiating_entity("admin").build(),
    )
    .claims()
)
signer = Signer(private_key, "RS256", "key-1")  # a joserfc RSAKey, ECKey or OKPKey
encoded_set = signer.sign(claims)  # typ secevent+jwt, kid key-1
```

## Examples

[`examples-receiver/`](examples-receiver/README.md) holds the ports of the Spring Boot examples: a Keycloak compose
setup with the `ssf-demo` realm of the other repositories, and `examples-receiver/fastapi/resource-server`,
an OAuth2 resource server on FastAPI that registers its stream at Keycloak (push, or `--poll`),
validates access tokens with the transmitter's keys and rejects them once their session was
revoked, with a `curl` walk-through. The OIDC client and SCIM provisioning examples are not
ported yet.

[`examples-transmitter/`](examples-transmitter/README.md) holds an application on FastAPI that is
a transmitter, with the experimental `easyssf-transmitter`: it publishes a CAEP session revoked
event when a session ends, and a receiver manages its stream and is pushed to or polls. A second
one is a trust domain authority that publishes the events of the OpenID WISE profile (draft).

## Conformance

The receiver is tested against the OpenID conformance suite's SSF and CAEP receiver test plans,
with push and poll delivery. [`conformance/`](conformance) is a workspace member of its own: the
receiver under test that plays the stream operations a test module expects, the suite started in
Docker by testcontainers-python, and the four plan tests. They are skipped unless asked for, as a
plan takes minutes:

```sh
EASYSSF_CONFORMANCE_TESTS=true uv run pytest conformance/tests/test_plans.py -v
```

See [`conformance/README.md`](conformance/README.md) for the plans, the suite image
(`release-v5.3.5`, pinned by digest, the same as in the Java, Go, .NET and Rust repositories) and
manual runs against a suite of your own.

## Not included (yet)

- A transmitter: this is a receiver library. `new_set` and `easyssf.core.signing` make and sign
  SETs for tests and small senders; the stream management and delivery of a transmitter are not
  here.
- An OpenTelemetry or Prometheus implementation of `Metrics`; it is a small protocol, implement
  it over your meter.
- The Litestar and Flask integrations, and the ports of the OIDC client and SCIM provisioning
  examples: next.

## Build

```sh
uv sync --all-packages                        # the workspace, every member, the dev tools
uv run pytest                                 # everything, in-process, no network, no Docker
uv run ruff check . && uv run ruff format --check .
uv run mypy easyssf-core/src easyssf-receiver/src easyssf-test/src easyssf-receiver-fastapi/src easyssf-receiver-sqlalchemy/src easyssf-transmitter/src conformance/src examples-receiver/fastapi/resource-server/src examples-transmitter/fastapi/transmitter/src examples-transmitter/fastapi/wise-transmitter/src
```

See [AGENTS.md](AGENTS.md) for the layout, the porting rules and the conventions of the code.
