"""TLS 1.3 no canal: cadeia e hostname verificados, handshake do TP3 dentro do túnel."""

import asyncio
import datetime
import ssl
import uuid

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from helpers import make_id_token, running_server

from client.client import ChatClient
from common import tls
from common.config import ClientConfig


async def _fixed_token(token: str) -> str:
    return token


def _cert(subject, key, issuer, issuer_key, *, ca, san=None):
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        # O OpenSSL 3 em modo estrito (padrão do Python 3.13) exige SKI/AKI
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False
        )
    )
    if ca:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=False, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
    if san:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    """AC de teste (faz o papel do Let's Encrypt) e certificado do servidor para 'localhost'."""
    d = tmp_path_factory.mktemp("pki")
    ca_key, srv_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca = _cert("AC de teste", ca_key, "AC de teste", ca_key, ca=True)
    srv = _cert("localhost", srv_key, "AC de teste", ca_key, ca=False, san="localhost")
    pem = serialization.Encoding.PEM
    (d / "ca.pem").write_bytes(ca.public_bytes(pem))
    # fullchain como o do Let's Encrypt: folha + intermediária (aqui, a própria AC)
    (d / "fullchain.pem").write_bytes(srv.public_bytes(pem) + ca.public_bytes(pem))
    (d / "privkey.pem").write_bytes(
        srv_key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    return d


@pytest.fixture
def server_ctx(pki):
    return tls.server_context(pki / "fullchain.pem", pki / "privkey.pem")


async def _open(port, ctx, hostname="localhost"):
    return await asyncio.open_connection("127.0.0.1", port, ssl=ctx, server_hostname=hostname)


async def test_handshake_tp3_runs_inside_tls13(identity, pki, server_ctx):
    _, cert = identity
    async with running_server(identity, ssl_context=server_ctx) as (relay, port):
        reader, writer = await _open(port, tls.client_context(pki / "ca.pem"))
        try:
            assert tls.describe(writer).startswith("TLSv1.3 ")
            client = ChatClient(
                cert, "alice", uuid.uuid4().bytes, id_token_provider=lambda: _fixed_token(make_id_token()),
            )
            await client.handshake(reader, writer)
            assert len(relay.sessions) == 1
        finally:
            writer.close()


async def test_wrong_hostname_is_rejected(identity, pki, server_ctx):
    async with running_server(identity, ssl_context=server_ctx) as (_, port):
        with pytest.raises(ssl.SSLCertVerificationError, match="Hostname mismatch"):
            await _open(port, tls.client_context(pki / "ca.pem"), hostname="outro.exemplo.com")


async def test_untrusted_ca_is_rejected(identity, server_ctx):
    # Sem a AC de teste, só as ACs do sistema valem: um certificado não emitido por elas é recusado
    async with running_server(identity, ssl_context=server_ctx) as (_, port):
        with pytest.raises(ssl.SSLCertVerificationError):
            await _open(port, tls.client_context())


async def test_tls12_client_is_rejected(identity, pki, server_ctx):
    ctx = tls.client_context(pki / "ca.pem")
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    async with running_server(identity, ssl_context=server_ctx) as (_, port):
        with pytest.raises((ssl.SSLError, ConnectionError)):
            await _open(port, ctx)


async def test_plaintext_client_gets_no_protocol_data(identity, server_ctx):
    # Um cliente sem TLS não chega ao handshake do TP3: o servidor não responde com HELLO_RESP
    async with running_server(identity, ssl_context=server_ctx) as (relay, port):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"\x00" * 64)
        data = await asyncio.wait_for(reader.read(), 5)
        writer.close()
        assert not relay.sessions
        assert b"\x00" * 64 not in data


def test_server_hostname_defaults_to_host():
    assert ClientConfig("srv.exemplo.com", 9000, None, "INFO").server_hostname == "srv.exemplo.com"
    assert ClientConfig("127.0.0.1", 9000, None, "INFO", tls_server_name="x.duckdns.org").server_hostname == (
        "x.duckdns.org"
    )
