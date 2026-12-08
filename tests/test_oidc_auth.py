import asyncio
import struct
import uuid
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import pytest

from client.client import ChatClient, HandshakeError, run
from common.config import ClientConfig
from common.framing import encode_error, encode_frame
from common.messages import Auth, AuthOk, MessageError
from common.protocol import ErrorCode, MsgType


def test_oidc_protocol_values_are_stable():
    assert MsgType.AUTH == 0x05
    assert MsgType.AUTH_OK == 0x06
    assert ErrorCode.AUTH_REQUIRED == 0x08
    assert ErrorCode.AUTH_INVALID == 0x09
    assert ErrorCode.FORBIDDEN == 0x0A


def test_auth_round_trip_and_token_is_hidden_from_repr():
    message = Auth("nonce-123", "jwt.secret.value")
    assert Auth.parse(message.encode()) == message
    assert "jwt.secret.value" not in repr(message)


def test_auth_ok_round_trip_with_utf8_email():
    message = AuthOk("google-sub", "joão@example.com")
    assert AuthOk.parse(message.encode()) == message


@pytest.mark.parametrize("body", [b"", b"\x00x", b"\x02x", b"\x01\xffx"])
def test_auth_rejects_malformed_body(body):
    with pytest.raises(MessageError):
        Auth.parse(body)


@pytest.mark.parametrize("body", [b"", b"\x00x", b"\x02ab", b"\x01\xffx"])
def test_auth_ok_rejects_malformed_body(body):
    with pytest.raises(MessageError):
        AuthOk.parse(body)


def _reader_with(frame_bytes):
    reader = asyncio.StreamReader()
    reader.feed_data(frame_bytes)
    reader.feed_eof()
    return reader


async def test_authenticate_sends_auth_and_stores_server_identity(identity):
    client = ChatClient(identity[1], "alice", uuid.uuid4().bytes)
    writer = Mock(drain=AsyncMock())
    reader = _reader_with(encode_frame(MsgType.AUTH_OK, AuthOk("sub-1", "alice@example.com").encode()))

    await client.authenticate(reader, writer, "jwt.secret.value", "nonce-123", timeout=1)

    sent = writer.write.call_args.args[0]
    length, msg_type = struct.unpack(">IB", sent[:5])
    assert msg_type == MsgType.AUTH
    assert Auth.parse(sent[5:5 + length - 1]) == Auth("nonce-123", "jwt.secret.value")
    writer.drain.assert_awaited_once()
    assert client.auth == {
        "id_token": "jwt.secret.value",
        "email": "alice@example.com",
        "google_sub": "sub-1",
    }


async def test_authenticate_raises_on_auth_invalid(identity):
    client = ChatClient(identity[1], "alice", uuid.uuid4().bytes)
    writer = Mock(drain=AsyncMock())
    reader = _reader_with(encode_error(ErrorCode.AUTH_INVALID))

    with pytest.raises(HandshakeError, match="AUTH_INVALID"):
        await client.authenticate(reader, writer, "jwt", "nonce", timeout=1)
    assert client.auth is None


async def test_run_requires_google_credentials_before_login(monkeypatch):
    login = Mock()
    monkeypatch.setattr("client.client.oauth.login", login)
    config = ClientConfig("127.0.0.1", 9000, Path("unused.crt"), "INFO")

    with pytest.raises(SystemExit, match="GOOGLE_CLIENT_ID e GOOGLE_CLIENT_SECRET"):
        await run(config, "alice", uuid.uuid4())
    login.assert_not_called()
