"""Autenticação OIDC do usuário via Google (TP4).

Authorization Code + PKCE (RFC 8252/7636): o cliente abre o navegador, recebe
o `code` num listener HTTP local (loopback) e troca por um ID Token. O
servidor valida a assinatura (JWKS do Google), `exp`/`iat`/`iss`/`aud` e
`email_verified` antes de aceitar a sessão.

Nunca logar: id_token (JWT), code_verifier, client_secret, code de
autorização, access_token/refresh_token. google_sub e email são seguros de
logar (auditoria). JWKS é material público.
"""

import base64
import hashlib
import json
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Optional

import jwt

GOOGLE_ISSUERS = frozenset({"accounts.google.com", "https://accounts.google.com"})
GOOGLE_AUTH_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"
GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs"

_JWKS_FALLBACK_TTL = 3600  # segundos, usado quando a resposta não traz Cache-Control


class OidcError(Exception):
    pass


class TokenValidationError(OidcError):
    pass


@dataclass(frozen=True)
class IdentityClaims:
    google_sub: str
    email: str
    email_verified: bool
    name: str


@dataclass(frozen=True)
class PkceChallenge:
    verifier: str
    challenge: str  # base64url(SHA256(verifier)), sem padding


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def generate_pkce() -> PkceChallenge:
    verifier = _b64url(secrets.token_bytes(32))
    challenge = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    return PkceChallenge(verifier, challenge)


def build_authorization_url(
    *, client_id: str, redirect_uri: str, pkce: PkceChallenge, state: str, nonce: str,
) -> str:
    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": "openid email profile",
        "code_challenge": pkce.challenge,
        "code_challenge_method": "S256",
        "state": state,
        "nonce": nonce,
        "access_type": "online",
    }
    return f"{GOOGLE_AUTH_ENDPOINT}?{urllib.parse.urlencode(params)}"


class _CallbackHandler(BaseHTTPRequestHandler):
    """Atende exatamente uma requisição GET /callback e guarda o resultado no server."""

    def do_GET(self) -> None:  # noqa: N802 (nome imposto pelo BaseHTTPRequestHandler)
        query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        self.server.result = {k: v[0] for k, v in query.items()}  # type: ignore[attr-defined]
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write("Login concluído. Pode voltar para o terminal.".encode("utf-8"))

    def log_message(self, format: str, *args) -> None:  # silencia log padrão do http.server
        pass


def run_redirect_server(*, port: int, expected_state: str, timeout: float) -> str:
    """Bloqueante: sobe um listener loopback, aceita 1 callback e devolve o `code`.

    Levanta OidcError em timeout, erro reportado por `?error=` ou `state` divergente
    (CSRF). Chame via asyncio.to_thread para não bloquear o event loop.
    """
    server = HTTPServer(("127.0.0.1", port), _CallbackHandler)
    server.timeout = timeout
    server.result = None  # type: ignore[attr-defined]
    try:
        server.handle_request()
    finally:
        server.server_close()
    result = getattr(server, "result", None)
    if result is None:
        raise OidcError("tempo esgotado esperando o redirect do Google")
    if "error" in result:
        raise OidcError(f"Google recusou o login: {result['error']}")
    if result.get("state") != expected_state:
        raise OidcError("state do callback não corresponde (possível CSRF)")
    code = result.get("code")
    if not code:
        raise OidcError("callback sem code")
    return code


def _http_post_form(url: str, data: dict) -> dict:
    body = urllib.parse.urlencode(data).encode("ascii")
    request = urllib.request.Request(url, data=body, method="POST")
    request.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with urllib.request.urlopen(request, timeout=15) as resp:  # noqa: S310 (URL fixa do Google)
            return json.loads(resp.read())
    except (urllib.error.URLError, json.JSONDecodeError) as e:
        raise OidcError(f"falha ao contatar o endpoint de token: {e}") from None


def _http_get_json(url: str) -> tuple[dict, Optional[int]]:
    try:
        with urllib.request.urlopen(url, timeout=15) as resp:  # noqa: S310 (URL fixa do Google)
            body = json.loads(resp.read())
            max_age = _parse_max_age(resp.headers.get("Cache-Control", ""))
            return body, max_age
    except (urllib.error.URLError, json.JSONDecodeError) as e:
        raise OidcError(f"falha ao buscar JWKS: {e}") from None


def _parse_max_age(cache_control: str) -> Optional[int]:
    for part in cache_control.split(","):
        part = part.strip()
        if part.startswith("max-age="):
            try:
                return int(part[len("max-age="):])
            except ValueError:
                return None
    return None


def exchange_code_for_tokens(
    *, client_id: str, client_secret: str, redirect_uri: str, code: str, verifier: str,
) -> dict:
    """Troca o `code` + `code_verifier` pelos tokens no endpoint do Google. Bloqueante."""
    return _http_post_form(GOOGLE_TOKEN_ENDPOINT, {
        "client_id": client_id,
        "client_secret": client_secret,
        "redirect_uri": redirect_uri,
        "code": code,
        "code_verifier": verifier,
        "grant_type": "authorization_code",
    })


class _JwksCache:
    """Cache em memória das JWKS do Google, por URL. TTL do Cache-Control, fallback 1h."""

    def __init__(self) -> None:
        self._entries: dict[str, tuple[dict, float]] = {}  # url -> (jwks, expira_em)

    def get(self, jwks_url: str = GOOGLE_JWKS_URL, *, force: bool = False) -> dict:
        cached = self._entries.get(jwks_url)
        if cached is not None and not force and time.monotonic() < cached[1]:
            return cached[0]
        jwks, max_age = _http_get_json(jwks_url)
        ttl = max_age if max_age and max_age > 0 else _JWKS_FALLBACK_TTL
        self._entries[jwks_url] = (jwks, time.monotonic() + ttl)
        return jwks

    def seed(self, jwks_url: str, jwks: dict, ttl: float = _JWKS_FALLBACK_TTL) -> None:
        """Só para testes: injeta uma JWKS fake sem bater na rede."""
        self._entries[jwks_url] = (jwks, time.monotonic() + ttl)


_jwks_cache = _JwksCache()


def _signing_key(jwks: dict, kid: str) -> str:
    for key in jwks.get("keys", []):
        if key.get("kid") == kid:
            return jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(key))
    raise TokenValidationError("chave de assinatura (kid) não encontrada na JWKS")


def validate_id_token(
    id_token: str,
    *,
    audience: str,
    nonce: Optional[str] = None,
    jwks_url: str = GOOGLE_JWKS_URL,
    jwks_cache: _JwksCache = _jwks_cache,
) -> IdentityClaims:
    """Valida assinatura (RS256/JWKS), exp/iat/iss/aud, nonce (se dado) e email_verified.

    Levanta TokenValidationError em qualquer falha de validação (nunca interpola o
    token ou os claims crus na mensagem). Levanta OidcError se a JWKS não puder ser
    obtida.
    """
    try:
        header = jwt.get_unverified_header(id_token)
    except jwt.InvalidTokenError as e:
        raise TokenValidationError(f"cabeçalho do ID Token inválido: {type(e).__name__}") from None
    kid = header.get("kid")
    if not kid:
        raise TokenValidationError("ID Token sem kid no cabeçalho")

    jwks = jwks_cache.get(jwks_url)
    try:
        key = _signing_key(jwks, kid)
    except TokenValidationError:
        jwks = jwks_cache.get(jwks_url, force=True)  # rotação de chave: tenta refetch 1x
        key = _signing_key(jwks, kid)

    try:
        claims = jwt.decode(
            id_token, key, algorithms=["RS256"], audience=audience, issuer=list(GOOGLE_ISSUERS),
        )
    except jwt.InvalidTokenError as e:
        raise TokenValidationError(f"ID Token inválido: {type(e).__name__}") from None

    if nonce is not None and claims.get("nonce") != nonce:
        raise TokenValidationError("nonce do ID Token não corresponde")
    if not claims.get("email_verified"):
        raise TokenValidationError("email não verificado pelo Google")
    email = claims.get("email")
    sub = claims.get("sub")
    if not email or not sub:
        raise TokenValidationError("ID Token sem sub ou email")

    return IdentityClaims(google_sub=sub, email=email, email_verified=True, name=claims.get("name", ""))
