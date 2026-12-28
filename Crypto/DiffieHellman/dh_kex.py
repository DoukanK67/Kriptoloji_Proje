
"""Finite-field Diffie-Hellman using the 2048-bit RFC 3526 group 14."""
from __future__ import annotations

import hashlib
import secrets

from Crypto.interfaces import KeyExchangeProvider

_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16
)

_G = 2
_SIZE = (_P.bit_length() + 7) // 8


def _derive(shared: int) -> bytes:
    return hashlib.sha256(
        shared.to_bytes(_SIZE, "big")
    ).digest()[:16]


class DHKeyExchange(KeyExchangeProvider):
    algorithm_name = "DH-2048"

    def __init__(self):
        self._private = None

    def server_initiate(self) -> bytes:
        self._private = secrets.randbelow(_P - 3) + 2
        public = pow(_G, self._private, _P)

        return (
            _P.to_bytes(_SIZE, "big")
            + _G.to_bytes(1, "big")
            + public.to_bytes(_SIZE, "big")
        )

    def client_respond(self, server_public_bytes: bytes) -> tuple[bytes, bytes]:
        if len(server_public_bytes) != (_SIZE * 2 + 1):
            raise ValueError(
                "DH sunucu parametrelerinin boyutu geçersiz."
            )

        p = int.from_bytes(
            server_public_bytes[:_SIZE], "big"
        )

        g = server_public_bytes[_SIZE]

        server_public = int.from_bytes(
            server_public_bytes[_SIZE + 1:], "big"
        )

        if p != _P or g != _G or not (2 <= server_public <= p - 2):
            raise ValueError(
                "DH sunucu açık parametreleri geçersiz."
            )

        private = secrets.randbelow(p - 3) + 2
        client_public = pow(g, private, p)
        shared = pow(server_public, private, p)

        return (
            client_public.to_bytes(_SIZE, "big"),
            _derive(shared)
        )

    def server_finalize(self, client_response_bytes: bytes) -> bytes:
        if self._private is None:
            raise RuntimeError(
                "DH sunucu özel anahtarı oluşturulmamış."
            )

        if len(client_response_bytes) != _SIZE:
            raise ValueError(
                "DH istemci açık anahtar boyutu geçersiz."
            )

        client_public = int.from_bytes(
            client_response_bytes, "big"
        )

        if not (2 <= client_public <= _P - 2):
            raise ValueError(
                "DH istemci açık anahtarı geçersiz."
            )

        return _derive(
            pow(client_public, self._private, _P)
        )

