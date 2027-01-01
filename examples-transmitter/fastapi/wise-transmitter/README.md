# example-fastapi-wise-transmitter

A trust domain authority on FastAPI that tells its relying parties what happens to its workloads,
with the events of the OpenID Workload Identity Shared Events profile (WISE), which is a draft.
The transmitter is the experimental [`easyssf-transmitter`](../../../easyssf-transmitter), a proof
of concept that keeps its streams and its outbox in memory. Not published. The port of the Spring
Boot `example-wise-transmitter` of the Java library.

```sh
uv run example-wise-transmitter                      # http://localhost:9005
SSF_INSECURE_PUSH_URLS='http://localhost:8081/*' uv run example-wise-transmitter   # to push to a receiver without TLS
```

`SSF_ISSUER`, `SSF_RECEIVER_TOKEN` (`demo-token`) and `TRUST_DOMAIN` (`trust.example.com`)
override the defaults.

## What is of the profile

easyssf has no constants for the event types of a draft, as their names and their namespace may
still change. The application names them itself, in [`wise.py`](src/example_wise_transmitter/wise.py):
the family `wise` with its namespace, and each of the 26 event types with what it is about (a
workload or the trust domain) and the members its payload has to have. `wise.register()` gives
each an alias, `WiseWorkloadDisabled` for `workload-disabled`, and lets the name of the family
stand for all of them. The application follows the draft by changing that file.

The transmitter is set up for the profile in `create_transmitter`:

| | |
|---|---|
| `events_supported=["wise"]` | every event type of the family |
| `default_subjects="NONE"` | a stream gets nothing until its receiver has added a subject (WISE, "Authorization") |
| `subject_matcher=uri_origin_matcher` | a trust domain a receiver added (`wimse://trust.example.com`, the Workload Identifier Origin) stands for every workload under it |

Events are built member by member with `GenericEvent.builder`, with the names the profile has for
the members, and every event gets an `event_timestamp` (WISE, "Common Mandatory Claims").

## The endpoints

| | |
|---|---|
| `GET /.well-known/ssf-configuration`, `GET /jwks` | the transmitter metadata and the keys its SETs are signed with |
| `/streams`, `/status`, `/subjects/add`, `/subjects/remove`, `/verify`, `/poll/{stream_id}` | stream management and poll delivery, for the receiver with the token `demo-token` |
| `POST /workloads/{workload}/disable?reason=compromise` | a workload is disabled and its credential revoked with it: two events with one `txn` (WISE, "Correlating Related Events") |
| `POST /events/{event}?workload=...&txn=...` | any event of the profile by its name, with its members as the body |

The two endpoints that publish are open to everybody: this is a demo.

```sh
TOKEN=demo-token
WISE=https://schemas.openid.net/secevent/wise/event-type
# a relying party creates its stream, which it polls
curl -s -X POST localhost:9005/streams -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d "{\"delivery\": {\"method\": \"urn:ietf:rfc:8936\"}, \"events_requested\": [\"$WISE/workload-disabled\", \"$WISE/credential-revoked\"]}"
# and follows the trust domain, and with it every workload of the trust domain
curl -s -X POST localhost:9005/subjects/add -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"stream_id": "<stream_id>", "subject": {"format": "uri", "uri": "wimse://trust.example.com"}}'
# a workload is disabled
curl -s -X POST 'localhost:9005/workloads/payment-service/disable?reason=compromise'
# any other event of the profile
curl -s -X POST 'localhost:9005/events/credential-rotated?workload=payment-service' -H 'Content-Type: application/json' \
     -d '{"credential_type": "wit"}'
# the relying party fetches the SETs
curl -s -X POST localhost:9005/poll/<stream_id> -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{}'
```

`uv run pytest examples-transmitter/fastapi/wise-transmitter` runs the application with a relying
party that manages its stream and polls, in-process. The `.http` file of the Java example, with a
request for every event type, is not ported.
