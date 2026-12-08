"""Login Google com OAuth 2.0 Authorization Code + PKCE, sem dependências externas."""

import base64
import hashlib
import http.server
import json
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from dataclasses import dataclass, field

AUTHORIZATION_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"
OAUTH_SCOPES = "openid email profile"


class OAuthError(RuntimeError):
    """Falha legível no fluxo de login Google."""


@dataclass(frozen=True)
class LoginResult:
    id_token: str = field(repr=False)
    nonce: str = field(repr=False)


def pkce_challenge(code_verifier: str) -> str:
    """Calcula o challenge S256 definido na RFC 7636."""
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _authorization_url(
    client_id: str,
    redirect_uri: str,
    state: str,
    nonce: str,
    code_challenge: str,
) -> str:
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": OAUTH_SCOPES,
        "state": state,
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "prompt": "select_account",
    }
    return f"{AUTHORIZATION_ENDPOINT}?{urllib.parse.urlencode(params)}"


def login(client_id: str, client_secret: str, timeout: float = 120) -> LoginResult:
    """Abre o login Google e devolve o ID Token e nonce para o servidor validar."""
    if not client_id.strip() or not client_secret.strip():
        raise OAuthError("configure GOOGLE_CLIENT_ID e GOOGLE_CLIENT_SECRET no arquivo .env")
    if timeout <= 0:
        raise OAuthError("o prazo para login deve ser maior que zero")

    started = time.monotonic()
    code_verifier = secrets.token_urlsafe(64)
    challenge = pkce_challenge(code_verifier)
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    callback: dict[str, str | OAuthError] = {}

    class CallbackHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            params = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, keep_blank_values=True)
            received_state = params.get("state", [])
            if received_state != [state]:
                callback["error"] = OAuthError("state do callback não confere; login cancelado por segurança")
                self.send_error(400, "State inválido")
                return

            provider_errors = params.get("error", [])
            if provider_errors:
                error = provider_errors[0]
                details = {
                    "access_denied": (
                        "login Google recusado (access_denied); confira se o usuário está na lista de test users"
                    ),
                }
                callback["error"] = OAuthError(details.get(error, f"login Google falhou ({error})"))
                self._respond("Login não concluído. Você pode fechar esta aba.", 400)
                return

            codes = params.get("code", [])
            if len(codes) != 1 or not codes[0]:
                callback["error"] = OAuthError("Google não retornou um código de autorização")
                self._respond("Login não concluído. Você pode fechar esta aba.", 400)
                return

            callback["code"] = codes[0]
            self._respond("Login concluído. Pode fechar esta aba e voltar ao terminal.", 200)

        def _respond(self, message: str, status: int) -> None:
            body = (
                "<!doctype html><html lang='pt-BR'><meta charset='utf-8'>"
                f"<title>Login Google</title><p>{message}</p></html>"
            ).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            # O caminho de callback contém o code; o log padrão do servidor o exporia.
            return

    try:
        callback_server = http.server.HTTPServer(("127.0.0.1", 0), CallbackHandler)
    except OSError as exc:
        raise OAuthError(f"não foi possível iniciar o callback local do Google: {exc}") from None

    with callback_server:
        redirect_uri = f"http://127.0.0.1:{callback_server.server_port}"
        url = _authorization_url(client_id, redirect_uri, state, nonce, challenge)
        print("Abra este endereço para entrar com sua conta Google:", flush=True)
        print(url, flush=True)
        remaining = timeout - (time.monotonic() - started)
        if remaining <= 0:
            raise OAuthError("prazo do login Google esgotado")
        callback_server.timeout = remaining

        def open_browser() -> None:
            try:
                webbrowser.open(url)
            except Exception as exc:
                # A URL já foi exibida para permitir abertura manual.
                callback["browser_error"] = OAuthError(
                    f"não foi possível abrir o navegador automaticamente ({type(exc).__name__})"
                )
                return

        listener = threading.Thread(target=callback_server.handle_request, daemon=True)
        listener.start()
        threading.Thread(target=open_browser, daemon=True).start()
        listener.join(remaining)
        if listener.is_alive():
            raise OAuthError("prazo do login Google esgotado")

    callback_error = callback.get("error")
    if isinstance(callback_error, OAuthError):
        raise callback_error
    code = callback.get("code")
    if not code:
        browser_error = callback.get("browser_error")
        if isinstance(browser_error, OAuthError):
            raise browser_error
        raise OAuthError("prazo do login Google esgotado; tente novamente")

    remaining = timeout - (time.monotonic() - started)
    if remaining <= 0:
        raise OAuthError("prazo do login Google esgotado antes da troca do código")

    form = urllib.parse.urlencode({
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "client_id": client_id,
        "client_secret": client_secret,
        "code_verifier": code_verifier,
    }).encode("ascii")
    request = urllib.request.Request(
        TOKEN_ENDPOINT,
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=remaining) as response:
            token_response = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise OAuthError(f"Google recusou a troca do código (HTTP {exc.code})") from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise OAuthError("não foi possível trocar o código com o Google; confira sua conexão") from None
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise OAuthError("Google retornou uma resposta inválida durante a troca do código") from None

    if not isinstance(token_response, dict):
        raise OAuthError("Google retornou uma resposta inválida durante a troca do código")
    if token_response.get("error"):
        error = token_response["error"]
        raise OAuthError(f"Google não concluiu o login ({error})")
    id_token = token_response.get("id_token")
    if not isinstance(id_token, str) or not id_token:
        raise OAuthError("resposta do Google não contém ID Token")
    return LoginResult(id_token=id_token, nonce=nonce)
