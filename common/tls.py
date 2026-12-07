"""Contextos TLS 1.3 do canal cliente-servidor (TP4).

O TLS protege o transporte (metadados do handshake, framing, tamanhos). O
handshake do TP3 e o E2E continuam iguais, agora dentro do túnel.
"""

import ssl
from pathlib import Path
from typing import Optional


def server_context(cert_path: Path, key_path: Path) -> ssl.SSLContext:
    """cert_path é a cadeia completa (fullchain.pem do Let's Encrypt)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert_path, key_path)
    return ctx


def client_context(ca_file: Optional[Path] = None) -> ssl.SSLContext:
    """Verifica cadeia e hostname.

    Sem ca_file usa o repositório de ACs do sistema, onde já está a raiz do Let's Encrypt (ISRG Root X1).
    """
    ctx = ssl.create_default_context(cafile=ca_file)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return ctx


def describe(writer) -> str:
    """Versão e cipher suite negociados, para o log."""
    obj = writer.get_extra_info("ssl_object")
    if obj is None:
        return "sem TLS"
    return f"{obj.version()} {obj.cipher()[0]}"
