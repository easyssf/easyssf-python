# easyssf-python for coding agents

Read this first, then the [README](README.md) for what the library does. This file holds what is
not obvious from the code: what the repository is, how it relates to the Java original and the
Go, .NET and Rust ports, the conventions it follows, and the commands that matter.

## What this is

Python building blocks for the OpenID Shared Signals Framework (SSF 1.0) with CAEP, RISC and SCIM
Events (RFC 9967): a framework independent, asyncio based **receiver** library, integrations for
Flask, FastAPI, Litestar and SQLAlchemy, and an in-process test transmitter. The code sits in the
authentication path of its users, so correctness of verification beats convenience everywhere.
A receiver, and a transmitter that is a proof of concept and not published. Apache-2.0. Status:
pre-1.0, version 0.10.0 in development, following what easyssf for Java ships as 0.10.0. The version follows the Java library, breaking changes are acceptable when the
CHANGELOG says so.

This is a port of [easyssf for Java](https://github.com/easyssf/easyssf), following the playbook
of [easyssf-go](https://github.com/easyssf/easyssf-go), [easyssf-rust](https://github.com/easyssf/easyssf-rust)
and [easyssf-dotnet](https://github.com/easyssf/easyssf-dotnet). The Java code is the reference
for protocol behaviour, names and tests; **the Go code is the closest in shape and the one to port
from** (one receiver package, options structs, a test transmitter over an in-process transport);
the Rust code is the second opinion. Local checkouts are expected at `../easyssf`, `../easyssf-go`,
`../easyssf-rust` and `../easyssf-dotnet`. On a protocol matter the Java code and the
specification win; on a Python matter this file wins.

One uv workspace, one `easyssf` namespace package (PEP 420, no `easyssf/__init__.py` anywhere).
Distributions, in dependency order:

| Distribution | Imports as | Holds | Port of | Depends on |
|---|---|---|---|---|
| `easyssf-core` | `easyssf.core` | The vocabulary: claims helpers, SETs (`EventToken`, `SetBuilder`), subjects, `DeliveryMethod`, `StreamRequest` (what a receiver asks of a stream) and `StreamConfiguration` (what a transmitter answers), `TransmitterMetadata`, event types with aliases, the typed CAEP, RISC and SCIM events; `easyssf.core.signing` signs SETs (extra `easyssf-core[signing]`, joserfc) | Go `ssf`, `ssf/eventtypes`, `ssf/{caep,risc,scim}`, `ssf/signing` | stdlib |
| `easyssf-receiver` | `easyssf.receiver` | The receiver: verification, de-duplication, push and poll, stream management, typed handlers, revocation, session termination, metrics, `ReceiverConfig`, `Transmitter`, `Receiver`; `easyssf.receiver.clientauth` authenticates at the token endpoint without a secret; `easyssf.receiver.asgi` and `.wsgi` mount the push endpoint on any framework | Go `receiver` | core, joserfc, cryptography, httpx |
| `easyssf-test` | `easyssf.testing` | `TestTransmitter`: signs SETs, serves metadata and JWK Set, issues tokens (to a client with a secret, `private_key_jwt`, a client assertion or a certificate), emulates stream management and the poll endpoint, in-process through an `httpx` transport, over TLS on a loopback port for mutual TLS (`start_tls`, `new_tls_identity`); `eventually`, `during`, `ManualClock`, signing helpers | Go `ssftest` | core, joserfc, cryptography, httpx |
| `easyssf-receiver-sqlalchemy` | `easyssf.sqlalchemy` | The three tables shared with Java, Go, .NET and Rust, on SQLAlchemy 2 (sync and async engines): `SqlJtiDedupStore`, `SqlTokenRevocationStore`, `SqlPollAckStore`, `Stores` (the three from a `ReceiverConfig`, `prepare_tables`, `cleanup`), the schema with its migrations and the check that identifiers are compared exactly; the shared part (`Operations`, `Migrator`, `key`) is `easyssf.core.sql`, behind the extra `easyssf-core[sql]` | Go `receiver/sqlstore`, `sqlcore` | core[sql], receiver, sqlalchemy |
| `easyssf-receiver-fastapi` | `easyssf.fastapi` | `push_router` / `push_router_for` (the push endpoint as an `APIRouter`), `revocation_dependency` for `Depends` and the ASGI `RevocationMiddleware`, `receiver_lifespan` for `FastAPI(lifespan=...)`, `health_router` | Rust `easyssf-receiver-axum` | receiver, fastapi |
| `easyssf-receiver-flask`, `-litestar` (later) | `easyssf.flask`, `easyssf.litestar` | The push route, the revocation middleware / guard, the lifecycle hooks of each framework | Rust `easyssf-receiver-axum` / `-actix-web` | receiver, the framework |
| `easyssf-transmitter` (not published, experimental) | `easyssf.transmitter` | A minimal transmitter, in memory, a proof of concept as in Java: `TransmitterSettings`, `Transmitter` (stream management, `publish`, the outbox with its drainer, poll; its stores are async protocols, in memory by default and in the tables of the Java library with `easyssf.transmitter.sql`, extra `easyssf-transmitter[sql]`), `TransmitterEndpoints` and `transmitter_app` (ASGI), receiver authentication (`FixedTokenAuthenticator`, `JwtAccessTokenAuthenticator`, `IntrospectionAuthenticator`, tokens bound to a certificate or a DPoP key in `oauth2.py`), what the application says about who gets what (`mapping.py`), `SigningKeys` for a key that changes, `OutboxAdministration` and `StreamAdministration` behind a `TransmitterAuthorizer` (`authorization.py`), a `SecretStore` for the header of the pushes, `TransmitterMetrics`, `TransmitterObservations`, `TransmitterLock`, the legacy profile (`Profile.SSE_CAEP`); see its README for what it leaves out | Java `easyssf-transmitter` | core[signing], joserfc, cryptography, httpx |
| `conformance/` (`easyssf-conformance`, not published) | `easyssf.conformance` | The OpenID conformance suite started with testcontainers-python, the receiver under test that plays the scenarios, the four plan tests (`EASYSSF_CONFORMANCE_TESTS=true`) and the `cts` script for manual runs | Go `conformance` | receiver, test, testcontainers, uvicorn |
| `examples-receiver/*` (`example-fastapi-resource-server`, not published) | `resource_server` | `examples-receiver/fastapi/resource-server`: the OAuth2 resource server on FastAPI that rejects access tokens once their Keycloak session was revoked (`config.py` the receiver configuration, `auth.py` the access token validation, `main.py` the app and the `resource-server` script); `examples-receiver/keycloak` the compose setup with the `ssf-demo` realm shared with the other repositories; the OIDC client and SCIM provisioning examples are not ported yet | Go `examples/resource-server` | receiver, fastapi, uvicorn |
| `examples-transmitter/*` (`example-fastapi-transmitter`, `example-fastapi-wise-transmitter`, not published) | `example_transmitter`, `example_wise_transmitter` | `examples-transmitter/fastapi/transmitter`: an application on FastAPI that is a transmitter and nothing else, with the endpoints of `easyssf-transmitter` mounted and one endpoint of its own that publishes a session revoked event; `examples-transmitter/fastapi/wise-transmitter`: a trust domain authority that publishes the events of the OpenID WISE profile (draft), with the event types of the draft in `wise.py` | Java `example-transmitter`, `example-wise-transmitter` | transmitter, fastapi, uvicorn |

New protocol behaviour goes into `easyssf-receiver`, new vocabulary into `easyssf-core`, framework
code only into the framework distributions, database code into `easyssf-receiver-sqlalchemy`.

## Build and test

```sh
uv sync --all-packages                        # the workspace with every member and the dev group
uv run pytest                                 # everything, in-process, no network, no Docker
uv run pytest easyssf-receiver/tests/test_verifier.py -k rejects   # one file, the negative tests
uv run ruff check . && uv run ruff format --check .   # CI fails on either
uv run mypy easyssf-core/src easyssf-receiver/src easyssf-test/src easyssf-receiver-fastapi/src easyssf-receiver-sqlalchemy/src easyssf-transmitter/src conformance/src examples-receiver/fastapi/resource-server/src examples-transmitter/fastapi/transmitter/src examples-transmitter/fastapi/wise-transmitter/src
cd conformance && EASYSSF_CONFORMANCE_TESTS=true uv run pytest tests/test_plans.py -v   # the suite in Docker, minutes per plan
cd conformance && EASYSSF_CONFORMANCE_TESTS=true uv run pytest tests/test_transmitter_plans.py -v   # the transmitter plans
EASYSSF_DATABASE_TESTS=true uv run pytest easyssf-receiver-sqlalchemy easyssf-transmitter   # the stores on PostgreSQL, MySQL and MariaDB in containers
```

- The tests need no network and no Docker: `TestTransmitter` answers in-process through the
  `httpx.AsyncClient` it hands out (`transmitter.client`), whose transport routes the transmitter's
  host to its handler and refuses every other host; `easyssf.testing.client_for(a, b)` routes to
  several. Time-dependent tests use `eventually`, `during` and a `ManualClock` moved by hand; no
  `asyncio.sleep` of more than a few milliseconds in a test. The one exception to "no socket":
  mutual TLS needs a handshake, so those tests serve the transmitter on a loopback port with
  `await transmitter.start_tls(...)` and call it with `server.client(identity)`.
- `easyssf.testing.shared_key()` is one 2048 bit RSA key per process: generating one takes long
  enough that the tests would crawl otherwise. `generate_key` always makes a fresh key, for SETs
  the receiver must reject.
- pytest runs with `asyncio_mode = "auto"`: an `async def test_...` just works, fixtures too.
- The conformance package is a workspace member; `uv run pytest` from the root runs its
  Docker-free tests (the scenarios against the test transmitter), the plan tests skip themselves
  unless `EASYSSF_CONFORMANCE_TESTS=true`. Run the plans only when a change touches stream
  management, polling, verification or the harness, and say so; the transmitter plans
  (`tests/test_transmitter_plans.py`) when it touches `easyssf-transmitter`; the suite images are pinned by
  digest in `conformance/src/easyssf/conformance/settings.py`, the same as in the other repositories.
- The tests of `easyssf-receiver-sqlalchemy` run on SQLite, on a sync and on an async engine,
  with every `uv run pytest`; with `EASYSSF_DATABASE_TESTS=true` they run on PostgreSQL (psycopg,
  sync and async), MySQL and MariaDB (PyMySQL) as well, in containers testcontainers starts. Run
  those when a change touches `easyssf.core.sql` or the stores, and say so. Oracle Database and
  Microsoft SQL Server are tested on a database somebody started, which takes accepting a
  license: `EASYSSF_TEST_ORACLE_URL` and `EASYSSF_TEST_SQLSERVER_URL` are the URLs of an engine
  (`oracle+oracledb://...`, `mssql+pymssql://...`), see the README of
  `easyssf-receiver-sqlalchemy`; without them those tests are not there. The tests of
  `easyssf-transmitter` run once with the state in memory and once on its database stores, on
  the same databases.
- `scratch/` is ignored by git: put plans, notes and throwaway scripts there, not into the tree.
- Do not commit, push, tag or publish unless asked.

## Porting

- The Go package maps to the distribution, the Go file to the module: `receiver/set.go` is
  `easyssf/receiver/verifier.py` (a module named `set` would shadow the builtin), `receiver/event.go`
  is `easyssf/receiver/event.py`, `ssf/token.go` is `easyssf/core/token.py`. Split a module that
  would exceed about 800 lines.
- Port a Go type with its tests, the negative tests (the SET that must be rejected) before the
  positive ones, and keep the test names as sentences in snake_case:
  `test_rejects_set_signed_with_unknown_key` for `TestRejectsSETSignedWithUnknownKey`, so that the
  five suites can be compared. One test module per Go test file: `receiver/set_test.go` is
  `easyssf-receiver/tests/test_verifier.py`.
- Names follow Go minus the package prefix, in PEP 8 case: `receiver.Verifier` is
  `easyssf.receiver.Verifier`, `receiver.JTIDedupStore` is `JtiDedupStore`, `receiver.Context` is
  `EventContext` (a `Context` says nothing in Python), `ssf.Claims` is `Claims`. Acronyms are
  words: `JwkSetSource`, `HttpJwkSetSource`, `jti`, `set_id`. Go getters are properties
  (`token.issuer`), predicates are `is_` properties (`subject.is_complex`), builders keep their
  chainable methods.
- `schema*.sql` and `migration/*.sql` of `easyssf-receiver-sqlalchemy` are copies of the Java
  files, byte for byte; `test_scripts_are_the_ones_of_the_java_library_byte_for_byte` compares
  them where the checkout of easyssf for Java is next to this one. Change them in the Java
  repository first. The same holds for the scripts of `easyssf.transmitter.sql`.

## Code conventions

- **Python 3.11 and up**, fully typed (`py.typed`, `mypy --strict` clean), `ruff` clean with the
  rules of the root `pyproject.toml` (line length 120, Google docstrings). Every public name has a
  docstring that starts with what it is; modules list their public names in `__all__` and the
  package `__init__` re-exports the public API of its modules.
- **asyncio throughout.** Everything that does I/O or waits is `async def`: the store protocols,
  `Verifier.verify`, `PushHandler.handle`, `Receiver.start`/`stop` (also `async with receiver:`).
  Background work (`StreamRegistrar`, `Poller`, `Transmitter`, `Receiver`) runs as `asyncio.Task`s
  owned by the component: `start()` returns at once, `stop()` cancels and awaits them. No threads
  in the library; a sync callable a user hands in as a handler or session terminator runs in a
  worker thread through `run_in_thread` of `_threads.py` (`asyncio.to_thread` that tells the
  processor about a thread that outlived a cancellation, so that the claim of the SET is only
  released when the thread ended), an async one is awaited. Sync adapters for sync
  frameworks (Flask) live in the framework distribution and run the receiver in a loop of their own.
- **Raw claims are `dict[str, Any]`** (`easyssf.core.Claims`), decoded with `json.loads`: Python
  integers are exact, so there is no `json.Number`; the accessors (`string_member`,
  `object_member`, `as_int`, `strings`, `audiences`, `event_timestamp`) read what any JSON decoder
  produces and reject `bool` where a number is expected. Typed accessors sit on top. Dicts keep
  insertion order; where Go sorts member names, keep the order received unless the Go code says why
  it sorts.
- **Lenient factories return `None`** (`EventToken.from_claims`, `SubjectIdentifier.from_claims`),
  no exceptions in library code for input that does not fit. Errors are exception classes in
  `easyssf.receiver.errors`: `RejectedError(code, description)` carries the RFC 8935 code,
  `TransmitterUnavailableError` is temporary, `InProgressError`, `HandlingError`, `StoreError`,
  `StreamError(status, ...)`, `IssuerMismatchError`, `ConfigurationError(failures)`; callers catch
  types, never match messages. Enumerations the specification may extend are open: subject formats,
  error codes and event type URIs are `str` constants (grouped in a class of constants where Go has
  a `const (...)` block), and the typed events keep an `OTHER` kind. Closed sets are `enum.Enum`
  (`DeliveryMethod`, `SubjectCompatibilityMode`, `StreamRegistrarState`, `ProcessingOutcome`).
- **Interfaces are `typing.Protocol`s with async methods**: `Verifier`, `JwkSetSource`,
  `JtiDedupStore`, `TokenRevocationStore`, `PollAckStore`, `SessionTerminator`, `TokenProvider`,
  `Authorizer`, `Handler`. Every protocol has an in-memory implementation and, where it holds state
  that must survive a restart, a SQLAlchemy one. The HTTP client is `httpx.AsyncClient`;
  tests give one with an in-process transport.
- **Options are dataclasses** (`VerifierOptions`, `ProcessorOptions`, `PollerOptions`, with
  defaults), read when the work is done. `Receiver` takes its parts as keyword arguments
  (`handlers=`, `http_client=`, `clock=`, `metrics=`, `dedup_store=`, `session_terminator=`,
  `transmitter_customizers=`, `logger=`) over a `ReceiverConfig`, a dataclass tree whose keys are
  those of the Java starter and the .NET options: `ReceiverConfig.from_mapping(d)` reads kebab-case
  (and snake_case) keys from any mapping (a parsed YAML, TOML or JSON file, `easyssf.receiver`
  being the root), durations as `"30s"`, `"24h"` or seconds. `ReceiverConfig.validate()` reports
  every failure at once with its key and is pure: it changes nothing, aliases are registered by
  `Receiver.__init__` after the whole configuration passed. Keep it that way.
- **joserfc checks the signature only.** The header is read with `jws.extract_compact` first so
  that `typ`, `alg` and `kid` failures carry our error codes, then `jws.deserialize_compact` is
  restricted to the one algorithm the header names and given the one key selected from the JWK
  Set. Every claim rule and every error code of RFC 8935 is in `JwtVerifier._validate_claims`,
  because a SET has no `exp` and a JWT library's claim validation would reject every SET.
- **A dropped request must not cancel the handlers.** `PushHandler.handle` runs the processing in
  a task shielded from the caller's cancellation (`asyncio.shield` over a task the handler owns); an
  exception in a handler is caught by the processor, counted as a failed handler and becomes a 500,
  and the dedup store releases the claim. A cancellation of `Processor.process` itself (a poller
  that stops) releases the claim too, before it goes on.
- **Time is `datetime` with `tzinfo=UTC`** and durations are `timedelta`. Components that measure
  time take a `Clock` (`Callable[[], datetime]`, `system_clock` by default) the tests move by hand.
- **Calls to the transmitter go through `exchange`/`send` in `transmitter.py`**: a per-call timeout
  (`DEFAULT_HTTP_TIMEOUT`, `easyssf.receiver.http.timeout`; a long poll gets its hold plus
  `LONG_POLL_MARGIN`), the `Authorizer` of the transmitter (the bearer token of its `TokenProvider`
  plus `easyssf.receiver.headers`), retries per `RetryOptions` on connection errors and 408/429/5xx
  (not for poll requests), one more try after a 401 when the authorizer implements
  `TokenInvalidator` and authorizes the request differently afterwards: a token that did not
  change is not sent twice. httpx does not follow redirects by default and the receiver follows them by
  hand through `UriPolicy.check_redirect`: same origin only (scheme, host, effective port), scheme
  per policy. Never pass `follow_redirects=True`.
- **`Transmitter` is a plain mutable dataclass** that `Receiver.__init__` fills from the
  configuration and `transmitter_customizers` may change. `Receiver` keeps them in configuration
  order, `default` first.
- **Logging** is `logging.getLogger("easyssf.receiver")` and friends with `extra={...}` attributes
  (`jti`, `transmitter`, `event` as alias). Metrics are the `Metrics` protocol under the Java names,
  `NoopMetrics` by default; an OpenTelemetry implementation is a separate distribution.
- **Protocol facts carry their source.** Docstrings cite the specification and section (`SSF 1.0
  8.1.4.1`, `RFC 9967, section 2.4`) and name the real-world deviation they tolerate. Keep that habit.
- **Strict by default, lenient by configuration.** The receiver rejects what the specification
  forbids and tolerates older drafts or known transmitter quirks only behind an explicit mode
  (`SubjectCompatibilityMode.LEGACY`, `allow-insecure-http`).
- **A transmitter speaks for its own issuer only.** `EventContext.subject_issuers` are the `iss`
  of the SET and what `subject-issuers` adds; a handler that acts on users, sessions or tokens
  checks `is_subject_issuer` for a subject that names an issuer and matches within the issuers
  for one that names none (`subject_matches_within`). The signature of a SET proves who sent it,
  not that the sender is responsible for the subject. `SessionTerminator.terminate_sessions`
  takes the issuers as an argument, as in Go, where Java has a default method: the argument
  cannot be overlooked, and a callable that takes the subject only is refused when it is wrapped.
- **The unverified issuer of a SET is not kept anywhere.** A metric tag, a log attribute that
  becomes a label: only after `Processor.known_issuer` (the optional `KnowsIssuer` of a
  `Verifier`) said it is a transmitter of the receiver.
- **A push endpoint is a `PushEndpoint`**: `authenticate(header)` before the body is read, then
  `handle(header, body)`. `PushHandler` is the one for all transmitters,
  `PushHandler.for_transmitter(issuer)` the one of a single transmitter, and
  `Receiver.push_endpoints` maps the paths `push.endpoints` asks for to them; the ASGI, WSGI and
  framework adapters serve that mapping and nothing else decides which endpoints exist.
- **Handlers are idempotent** and a SET that any handler fails on is delivered again. State that
  must survive a restart belongs in a store protocol with an in-memory and a SQLAlchemy
  implementation.
- Dataclasses are `frozen=True` unless something mutates them; `slots=True` where no one subclasses.
  Secrets (`client_secret`, `expected_auth_header`, tokens) never appear in `__repr__` or logs.

## Where things are

The Java test classes and their Python files, so that the five suites can be compared:

| Java tests | Go file | Python test module |
|---|---|---|
| `NimbusSsfSetVerifierTests`, `SsfTransmitterMetadataResolverTests` | `receiver/set_test.go`, `receiver/transmitter_test.go` | `easyssf-receiver/tests/test_verifier.py`, `test_transmitter.py` |
| `InMemorySsfJtiDedupStoreTests`, `SsfSetProcessorTests`, `SsfPushHandlerTests` | `receiver/dedup_test.go`, `processor_test.go`, `push_test.go` | `test_dedup.py`, `test_processor.py`, `test_push.py` |
| `SsfStreamManagementTests`, `SsfStreamVerificationTests` | `receiver/stream_test.go` | `test_stream.py` |
| `SsfPollerTests`, `SsfPollerRateLimitTests` | `receiver/poll_test.go` | `test_poll.py` |
| `SsfTransmittersTests`, the hosting tests of .NET | `receiver/transmitter_test.go`, `receiver_test.go` | `test_transmitter.py`, `test_receiver.py` |
| `ClientCredentialsSsfTransmitterTokenProviderTests`, `ClientAuthenticationEndToEndTests` | `receiver/transmitter_test.go` | `test_transmitter.py` |
| `SsfEventContextTests`, `SsfTokenRevocationTests` | `receiver/processor_test.go` | `test_event.py`, `test_processor.py`, `test_revocation.py` |
| `PerTransmitterPushEndpointIntegrationTests` of the Spring Boot starter | `receiver/receiver_test.go` | `test_receiver.py`, `easyssf-receiver-fastapi/tests/test_fastapi.py` |
| `SsfSessionTerminationEventHandlerTests`, `SsfSubjectClaimsMatcherTests` | `receiver/session_test.go` | `test_session.py` |
| `SsfCaepEventHandlerTests`, `SsfRiscEventHandlerTests`, `SsfScimEventHandlerTests` | `receiver/typed_handlers_test.go`, `ssf/{caep,risc,scim}/*_test.go` | `test_typed_handlers.py`, `easyssf-core/tests/test_{caep,risc,scim}.py` |
| `AbstractJdbcSsfStoresTests`, `AbstractJdbcSharedReceiversTests` | `receiver/sqlstore/*_test.go` | `easyssf-receiver-sqlalchemy/tests/test_stores.py`, `test_schema.py`, `test_keys.py`, `test_shared_receivers.py` |
| `ConformanceSuiteModulesTests`, `ConformanceRunLocalTransmitterTests`, the four plan tests | `conformance/modules_test.go`, `run_test.go`, `plans_test.go` | `conformance/tests/test_modules.py`, `test_run.py`, `test_plans.py` |

Client authentication without a secret is in `easyssf/receiver/clientauth.py` (Go
`receiver/clientauth.go`), the providers are the `with_private_key_jwt`, `with_client_assertion`
and `with_tls_client_authentication` factories of `ClientCredentialsTokenProvider`, under the
names of the Java `with...` factories. Unlike Go, `oauth2.private-key-jwt.private-key-password`
exists, as `cryptography` decrypts PKCS #8; like Go, there is no `http.ssl.bundle`: the client
certificate of mutual TLS is the one of the `httpx.AsyncClient` given as `http_client=`.

Not included, on purpose, as in the other ports: a published transmitter (`easyssf-transmitter` is
experimental, carries `Private :: Do Not Upload` and is in no release job; `easyssf-core` and
`easyssf-receiver` must not depend on it), an OpenTelemetry `Metrics` implementation, session store integrations beyond `SessionTerminator` and
`subject_matches_within`.
Subject formats that RFC 9493 dropped (`jwt_id`, `saml_assertion_id`) are not supported.

## Releasing

Releases go to [PyPI](https://pypi.org): the five libraries `easyssf-core`, `easyssf-receiver`,
`easyssf-test`, `easyssf-receiver-fastapi` and `easyssf-receiver-sqlalchemy`, always together and
at one version.
`easyssf-conformance`, `easyssf-transmitter` and the examples carry the classifier
`Private :: Do Not Upload`, so PyPI refuses them even if uploaded by mistake. `release.yml` runs on
a pushed tag `v<version>`. It checks that the tag matches the version of every member of the
workspace and takes the release notes from the `CHANGELOG.md` section of that version. It then
tests, lints, builds the five, checks that there is a wheel and an sdist of each at that version
(`twine check --strict`), and installs the wheels in a clean environment. The `publish` matrix
uploads each library in a job of its own, and the `github-release` job creates the GitHub release
with the files attached once all five are up, marked as a prerelease when the version has a label
(`0.8.0rc1`).

The upload uses [trusted publishing](https://docs.pypi.org/trusted-publishers/): no API token is
stored. Only the `publish` jobs have `id-token: write`, each in the GitHub environment
`pypi-<distribution>` (`pypi-easyssf-core`, ...). `pypa/gh-action-pypi-publish` exchanges the job's
OIDC token for a short-lived PyPI token for that one project and uploads with digital attestations
(PEP 740). Each of the five projects on PyPI has a trusted publisher that names owner `easyssf`,
repository `easyssf-python`, workflow `release.yml` and its environment. One environment per
library is needed because PyPI accepts a pending publisher (the publisher of a project that does
not exist yet, in the PyPI account under Your projects, Publishing) only once per owner,
repository, workflow and environment, and holds at most three pending publishers at a time. The
first upload creates the project and turns its pending publisher into a regular one. A new
library therefore needs a GitHub environment and a pending publisher before its first release. A
required reviewer on the environments holds a release until approved.

A release goes through a commit like every other change:

1. Set the version in every `pyproject.toml`, and the pins between the members if the minor
   version changes, then `uv lock`.
2. Turn the `Unreleased` section of the changelog into `## [<version>] - <date>`.
3. Push and let CI pass, then push the tag on that commit (`git tag v<version> && git push origin
   v<version>`) and watch the workflow.

After a release, `main` starts the next version as a development version, as Java's
`0.10.0-SNAPSHOT` and .NET's `0.10.0-alpha.1` do: `version = "0.10.0.dev0"` everywhere, the pins at
`>=0.10.0.dev0,<0.11` (`<0.10` would exclude it), and the version `ci.yml` installs, then `uv lock`.
The release sets them to `0.10.0` and `>=0.10,<0.11`.

A rerun after a partial upload is safe: `skip-existing` leaves the files already on PyPI alone.
PyPI never accepts a file name twice, so a broken release is fixed with a new version, not a
re-upload.

## Documentation that changes with the code

- `README.md` is the user document. A new setting, alias, subject format or handler is documented
  there in the same change.
- `CHANGELOG.md` follows Keep a Changelog; add to the `Unreleased` section in the voice of the
  existing entries.
