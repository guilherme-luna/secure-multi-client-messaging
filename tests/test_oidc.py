import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from helpers import OIDC_AUDIENCE, OIDC_JWKS_URL, connect, make_id_token, running_server

from common.oidc import TokenValidationError, validate_id_token


def _validate(token: str, **kwargs):
    kwargs.setdefault("audience", OIDC_AUDIENCE)
    return validate_id_token(token, jwks_url=OIDC_JWKS_URL, **kwargs)


# --- validate_id_token: caminho feliz e negativos (JWKS de teste, sem rede) ---


def test_accepts_valid_token():
    claims = _validate(make_id_token())
    assert claims.google_sub == "test-sub"
    assert claims.email == "alice@example.com"
    assert claims.email_verified is True


def test_rejects_wrong_audience():
    with pytest.raises(TokenValidationError):
        _validate(make_id_token(audience="outra-app"))


def test_rejects_expired_token():
    with pytest.raises(TokenValidationError):
        _validate(make_id_token(exp_delta=-10))


def test_rejects_wrong_issuer():
    with pytest.raises(TokenValidationError):
        _validate(make_id_token(issuer="https://nao-e-o-google.example"))


def test_rejects_unverified_email():
    with pytest.raises(TokenValidationError):
        _validate(make_id_token(email_verified=False))


def test_rejects_signature_from_another_key():
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(TokenValidationError):
        _validate(make_id_token(key=other_key))


def test_rejects_wrong_nonce():
    with pytest.raises(TokenValidationError):
        _validate(make_id_token(), nonce="esperado-mas-nao-no-token")


# --- Nível servidor: AUTH antes do HELLO ---


async def test_auth_accepted_completes_full_handshake(identity):
    async with running_server(identity) as (relay, port):
        conn = await connect(port, identity[1], "alice")
        session = relay.sessions[conn.client.client_id]
        assert session.google_sub == "test-sub"
        assert session.email == "alice@example.com"
        await conn.close()


async def test_auth_rejected_for_invalid_token(identity):
    async with running_server(identity) as (_, port):
        with pytest.raises(Exception, match="AUTH_REJECTED"):
            await connect(port, identity[1], "alice", id_token=make_id_token(audience="app-errada"))


async def test_blocked_google_sub_is_rejected(identity):
    async with running_server(identity, blocked_google_subs=("test-sub",)) as (_, port):
        with pytest.raises(Exception, match="AUTH_REJECTED"):
            await connect(port, identity[1], "alice")


async def test_disallowed_email_domain_is_rejected(identity):
    async with running_server(identity, allowed_email_domains=("empresa.com",)) as (_, port):
        with pytest.raises(Exception, match="AUTH_REJECTED"):
            await connect(port, identity[1], "alice", id_token=make_id_token(email="alice@outro.com"))


async def test_allowed_email_domain_is_accepted(identity):
    async with running_server(identity, allowed_email_domains=("example.com",)) as (_, port):
        conn = await connect(port, identity[1], "alice")
        await conn.close()


async def test_email_not_in_allowlist_is_rejected(identity):
    async with running_server(identity, allowed_emails=("so-esse@example.com",)) as (_, port):
        with pytest.raises(Exception, match="AUTH_REJECTED"):
            await connect(port, identity[1], "alice", id_token=make_id_token(email="outro@example.com"))


async def test_email_in_allowlist_is_accepted(identity):
    async with running_server(identity, allowed_emails=("alice@example.com",)) as (_, port):
        conn = await connect(port, identity[1], "alice")
        await conn.close()
