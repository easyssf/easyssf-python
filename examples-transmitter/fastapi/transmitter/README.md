# example-fastapi-transmitter

An application on FastAPI that is an SSF transmitter and nothing else, with the experimental
[`easyssf-transmitter`](../../../easyssf-transmitter): a proof of concept that keeps its streams and
its outbox in memory. Not published. The port of the Spring Boot `example-transmitter` of the Java
library.

```sh
uv run example-transmitter                      # http://localhost:9000
SSF_INSECURE_PUSH_URLS='http://localhost:8081/*' uv run example-transmitter   # to push to a receiver without TLS
```

| | |
|---|---|
| `GET /.well-known/ssf-configuration` | the transmitter metadata |
| `GET /jwks` | the keys its SETs are signed with |
| `/streams`, `/status`, `/subjects/add`, `/subjects/remove`, `/verify`, `/poll/{stream_id}` | stream management and poll delivery, for the receiver with the token `example-receiver-token` (`SSF_RECEIVER_TOKEN`) |
| `POST /logout` | the one endpoint of the application: `{"user": "alice", "session": "s1"}` publishes a CAEP session revoked event |

```sh
TOKEN=example-receiver-token
# a receiver creates its stream, which it polls
curl -s -X POST localhost:9000/streams -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"delivery": {"method": "urn:ietf:rfc:8936"}, "events_requested": ["https://schemas.openid.net/secevent/caep/event-type/session-revoked"]}'
# something happens in the application
curl -s -X POST localhost:9000/logout -H 'Content-Type: application/json' -d '{"user": "alice", "session": "s1"}'
# the receiver fetches the SETs: the verification event of the new stream and the session revoked event
curl -s -X POST localhost:9000/poll/<stream_id> -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{}'
```

`uv run pytest examples-transmitter` runs the application with the receiver of easyssf as its
receiver, in-process.
