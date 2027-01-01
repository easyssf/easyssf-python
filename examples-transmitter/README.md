# easyssf-python transmitter examples

Applications that are SSF transmitters, with the experimental
[`easyssf-transmitter`](../easyssf-transmitter). The transmitter is a proof of concept and not
published, and so are these.

| Example | |
|---|---|
| [`fastapi/transmitter`](fastapi/transmitter) | An application on FastAPI that is a transmitter and nothing else: it publishes a CAEP session revoked event when a session ends. |

| [`fastapi/wise-transmitter`](fastapi/wise-transmitter) | A trust domain authority that tells its relying parties what happens to its workloads, with the events of the OpenID WISE profile (draft). |

The receiver examples are in [`examples-receiver`](../examples-receiver).
