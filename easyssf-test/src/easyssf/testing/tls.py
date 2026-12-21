"""Mutual TLS for tests: self-signed identities and a :class:`TlsServer` that serves a
``TestTransmitter`` over TLS on a loopback port, for a receiver that authenticates with its TLS
client certificate (RFC 8705). The port of ``ssftest/tls.go`` of the Go port and the counterpart
of ``TestTlsIdentity`` of the Java library. The only part of the test support that opens a socket:
the in-process client has no handshake."""

from __future__ import annotations

import asyncio
import contextlib
import ssl
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Final, Self

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .clientauth import PEER_CERTIFICATE_EXTENSION

if TYPE_CHECKING:
    from collections.abc import Iterable
    from types import TracebackType

    from .transmitter import TestTransmitter

__all__ = ["TlsIdentity", "TlsServer", "TlsTransport", "certificate_der", "new_tls_identity"]

_MAX_HEAD: Final = 64 * 1024
_REASONS: Final = {200: "OK", 201: "Created", 204: "No Content", 400: "Bad Request", 401: "Unauthorized"}


@dataclass(frozen=True, slots=True)
class TlsIdentity:
    """A key with a self-signed certificate, for tests of mutual TLS: the identity of a transmitter
    that serves over TLS (``TestTransmitter.start_tls``) or of a receiver that authenticates with
    its certificate (RFC 8705). :func:`new_tls_identity` makes one."""

    certificate: x509.Certificate
    """The self-signed certificate."""
    key: ec.EllipticCurvePrivateKey
    """Its private key."""

    @property
    def certificate_pem(self) -> str:
        """The certificate, PEM encoded: the trust material for the peer."""
        return self.certificate.public_bytes(serialization.Encoding.PEM).decode()

    @property
    def certificate_der(self) -> bytes:
        """The certificate, DER encoded."""
        return self.certificate.public_bytes(serialization.Encoding.DER)

    @property
    def key_pem(self) -> str:
        """The private key as unencrypted PKCS #8, PEM encoded."""
        return self.key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ).decode()

    def load_into(self, context: ssl.SSLContext) -> None:
        """Makes the identity the certificate and key the context presents; ``ssl`` only reads
        them from files, which are removed again at once."""
        with tempfile.TemporaryDirectory(prefix="easyssf-tls-") as directory:
            certificate, key = Path(directory, "certificate.pem"), Path(directory, "key.pem")
            certificate.write_text(self.certificate_pem)
            key.touch(mode=0o600)
            key.write_text(self.key_pem)
            context.load_cert_chain(certificate, key)

    def client_context(self, *trusted_servers: TlsIdentity) -> ssl.SSLContext:
        """An ``ssl.SSLContext`` for a client that presents this identity and trusts the
        certificates of the given servers only, for ``httpx.AsyncClient(verify=...)``."""
        context = _client_context(trusted_servers)
        self.load_into(context)
        return context


def new_tls_identity(common_name: str, *hosts: str) -> TlsIdentity:
    """Makes a key (P-256) and a self-signed certificate with the given common name, valid for the
    given host names, for a day."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(hours=24))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    )
    if hosts:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(host) for host in hosts]), critical=False
        )
    return TlsIdentity(builder.sign(key, hashes.SHA256()), key)


def certificate_der(certificate: x509.Certificate | TlsIdentity) -> bytes:
    """The DER encoding of a certificate, or of the one of an identity."""
    if isinstance(certificate, TlsIdentity):
        return certificate.certificate_der
    return certificate.public_bytes(serialization.Encoding.DER)


def _client_context(trusted_servers: Iterable[TlsIdentity]) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    trusted = "".join(identity.certificate_pem for identity in trusted_servers)
    if trusted:
        context.load_verify_locations(cadata=trusted)
    return context


class TlsServer:
    """Serves a ``TestTransmitter`` over TLS on a loopback port, see ``TestTransmitter.start_tls``.
    An async context manager that closes the server on exit."""

    def __init__(self, transmitter: TestTransmitter, identity: TlsIdentity, server: asyncio.Server) -> None:
        self._transmitter = transmitter
        self._identity = identity
        self._server = server
        self._connections: set[asyncio.StreamWriter] = set()
        self._clients: list[httpx.AsyncClient] = []

    @classmethod
    async def start(
        cls, transmitter: TestTransmitter, identity: TlsIdentity, trusted_clients: Iterable[TlsIdentity] = ()
    ) -> TlsServer:
        """Starts the server on a free port of ``127.0.0.1``; ``TestTransmitter.start_tls`` calls it."""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        identity.load_into(context)
        # a certificate is asked for, not required; one that is not trusted fails the handshake
        context.verify_mode = ssl.CERT_OPTIONAL
        trusted = "".join(client.certificate_pem for client in trusted_clients)
        if trusted:
            context.load_verify_locations(cadata=trusted)
        holder: list[TlsServer] = []

        async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            await holder[0]._serve(reader, writer)

        server = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=context)
        holder.append(cls(transmitter, identity, server))
        return holder[0]

    @property
    def port(self) -> int:
        """The loopback port the server listens on."""
        return int(self._server.sockets[0].getsockname()[1])

    @property
    def identity(self) -> TlsIdentity:
        """The identity of the server, the trust material of its clients."""
        return self._identity

    def transport(self, identity: TlsIdentity | None = None) -> TlsTransport:
        """The ``httpx`` transport of :meth:`client`, for a client of one's own."""
        context = _client_context((self._identity,))
        if identity is not None:
            identity.load_into(context)
        return TlsTransport(self._transmitter.host, self.port, context)

    def client(self, identity: TlsIdentity | None = None) -> httpx.AsyncClient:
        """An ``httpx.AsyncClient`` that reaches the transmitter over TLS under its issuer, trusts
        the certificate of the server and presents the certificate of ``identity``; none if
        ``None``. Every other host is refused, as with the in-process client. Closed with the
        server."""
        client = httpx.AsyncClient(transport=self.transport(identity))
        self._clients.append(client)
        return client

    async def aclose(self) -> None:
        """Stops the server and closes its connections and the clients it handed out."""
        for client in self._clients:
            await client.aclose()
        self._clients.clear()
        self._server.close()
        for writer in list(self._connections):
            writer.close()
        with contextlib.suppress(Exception):
            await self._server.wait_closed()

    async def __aenter__(self) -> Self:
        """Returns the server."""
        return self

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, traceback: TracebackType | None
    ) -> None:
        """Closes the server."""
        await self.aclose()

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Serves the HTTP/1.1 requests of one connection through the handler of the transmitter."""
        self._connections.add(writer)
        tls = writer.get_extra_info("ssl_object")
        certificate = tls.getpeercert(binary_form=True) if tls is not None else None
        try:
            while True:
                try:
                    head = await reader.readuntil(b"\r\n\r\n")
                except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError, ssl.SSLError):
                    return
                lines = head.decode("latin-1").split("\r\n")
                parts = lines[0].split(" ")
                if len(parts) != 3 or len(head) > _MAX_HEAD:
                    return
                method, target = parts[0], parts[1]
                headers = [
                    (name.strip(), value.strip()) for name, _, value in (h.partition(":") for h in lines[1:] if h)
                ]
                lookup = {name.lower(): value for name, value in headers}
                body = await reader.readexactly(int(lookup.get("content-length", "0") or "0"))
                # the issuer stays the one of the transmitter, whatever the port of the server
                url = "https://" + lookup.get("host", self._transmitter.host) + target
                extensions = {PEER_CERTIFICATE_EXTENSION: certificate} if certificate else {}
                request = httpx.Request(method, url, headers=headers, content=body, extensions=extensions)
                response = await self._transmitter.handle(request)
                content = response.content
                reason = _REASONS.get(response.status_code, "Status")
                out = [f"HTTP/1.1 {response.status_code} {reason}"]
                out += [
                    f"{name}: {value}"
                    for name, value in response.headers.multi_items()
                    if name.lower() not in ("content-length", "transfer-encoding", "connection")
                ]
                out.append(f"Content-Length: {len(content)}")
                writer.write(("\r\n".join(out) + "\r\n\r\n").encode("latin-1") + content)
                await writer.drain()
                if lookup.get("connection", "").lower() == "close":
                    return
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError, ValueError):
            return
        finally:
            self._connections.discard(writer)
            writer.close()


class TlsTransport(httpx.AsyncBaseTransport):
    """An ``httpx`` transport that connects to a :class:`TlsServer` on its loopback port for
    requests to the host of the transmitter, with that host as the server name of the handshake,
    and refuses every other host with an ``httpx.ConnectError``.

    Args:
        host: the host of the transmitter's issuer.
        port: the loopback port of the server.
        context: the TLS configuration of the client: its trust and, for mutual TLS, its identity.
    """

    def __init__(self, host: str, port: int, context: ssl.SSLContext) -> None:
        self._host = host
        self._port = port
        self._transport = httpx.AsyncHTTPTransport(verify=context)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        """Sends the request to the server, over TLS."""
        if request.url.scheme != "https" or request.url.netloc.decode("ascii") != self._host:
            raise httpx.ConnectError(
                f"no route to {request.url}, the test transmitter is {self._host}", request=request
            )
        routed = httpx.Request(
            request.method,
            request.url.copy_with(host="127.0.0.1", port=self._port),
            headers=request.headers,  # with the Host of the transmitter
            stream=request.stream,
            extensions={**request.extensions, "sni_hostname": request.url.host},
        )
        return await self._transport.handle_async_request(routed)

    async def aclose(self) -> None:
        """Closes the connections of the transport."""
        await self._transport.aclose()
