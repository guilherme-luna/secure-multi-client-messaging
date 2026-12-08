import http.client
import json
import urllib.parse
from unittest.mock import MagicMock, Mock

import pytest

from client import oauth


def _complete_browser_callback(url, *, state=None, error=None):
    params = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
    redirect = urllib.parse.urlsplit(params["redirect_uri"][0])
    callback_params = {"state": state if state is not None else params["state"][0]}
    if error:
        callback_params["error"] = error
    else:
        callback_params["code"] = "codigo-de-teste"
    connection = http.client.HTTPConnection(redirect.hostname, redirect.port, timeout=2)
    connection.request("GET", f"/?{urllib.parse.urlencode(callback_params)}")
    response = connection.getresponse()
    response.read()
    connection.close()
    return True


def test_pkce_matches_rfc_7636_example():
    verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    assert oauth.pkce_challenge(verifier) == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


def test_login_authorization_parameters_and_code_exchange(monkeypatch, capsys):
    opened_urls = []
    monkeypatch.setattr(
        oauth.webbrowser,
        "open",
        lambda url: (opened_urls.append(url), _complete_browser_callback(url))[1],
    )
    response = MagicMock()
    response.read.return_value = json.dumps({"id_token": "jwt-falso"}).encode()
    response.__enter__ = Mock(return_value=response)
    response.__exit__ = Mock(return_value=False)
    urlopen = Mock(return_value=response)
    monkeypatch.setattr(oauth.urllib.request, "urlopen", urlopen)

    result = oauth.login("desktop-client-id", "segredo-local", timeout=3)

    assert result.id_token == "jwt-falso"
    assert result.nonce
    parsed = urllib.parse.urlsplit(opened_urls[0])
    assert parsed.scheme == "https"
    assert parsed.netloc == "accounts.google.com"
    params = urllib.parse.parse_qs(parsed.query)
    assert params["response_type"] == ["code"]
    assert params["client_id"] == ["desktop-client-id"]
    assert params["scope"] == ["openid email profile"]
    assert params["state"]
    assert params["nonce"] == [result.nonce]
    assert params["code_challenge_method"] == ["S256"]
    assert params["code_challenge"]
    assert params["prompt"] == ["select_account"]
    assert params["redirect_uri"][0].startswith("http://127.0.0.1:")
    request = urlopen.call_args.args[0]
    posted = urllib.parse.parse_qs(request.data.decode("ascii"))
    assert posted["grant_type"] == ["authorization_code"]
    assert posted["code"] == ["codigo-de-teste"]
    assert posted["redirect_uri"] == params["redirect_uri"]
    assert posted["client_id"] == ["desktop-client-id"]
    assert posted["client_secret"] == ["segredo-local"]
    assert oauth.pkce_challenge(posted["code_verifier"][0]) == params["code_challenge"][0]
    assert "jwt-falso" not in capsys.readouterr().out


def test_login_rejects_wrong_state_without_exchanging_code(monkeypatch):
    monkeypatch.setattr(
        oauth.webbrowser, "open", lambda url: _complete_browser_callback(url, state="state-incorreto")
    )
    urlopen = Mock()
    monkeypatch.setattr(oauth.urllib.request, "urlopen", urlopen)
    with pytest.raises(oauth.OAuthError, match="state do callback"):
        oauth.login("desktop-client-id", "segredo-local", timeout=3)
    urlopen.assert_not_called()


def test_login_explains_access_denied(monkeypatch):
    monkeypatch.setattr(
        oauth.webbrowser, "open", lambda url: _complete_browser_callback(url, error="access_denied")
    )
    with pytest.raises(oauth.OAuthError, match="access_denied"):
        oauth.login("desktop-client-id", "segredo-local", timeout=3)


def test_login_times_out_waiting_for_callback(monkeypatch):
    monkeypatch.setattr(oauth.webbrowser, "open", lambda _url: True)
    with pytest.raises(oauth.OAuthError, match="prazo do login"):
        oauth.login("desktop-client-id", "segredo-local", timeout=0.01)
