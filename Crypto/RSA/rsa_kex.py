
"""RSA-2048 based transport of a freshly generated AES-128 session key."""
from __future__ import annotations

import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from Crypto.interfaces import KeyExchangeProvider


class RSAKeyExchange(KeyExchangeProvider):
    algorithm_name = "RSA-2048"

    def __init__(self):
        self._private_key = None

    def server_initiate(self) -> bytes:
        self._private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )

        return self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def client_respond(self, server_public_bytes: bytes) -> tuple[bytes, bytes]:
        public_key = serialization.load_der_public_key(
            server_public_bytes
        )

        aes_key = os.urandom(16)

        encrypted_key = public_key.encrypt(
            aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

        return encrypted_key, aes_key

    def server_finalize(self, client_response_bytes: bytes) -> bytes:
        if self._private_key is None:
            raise RuntimeError(
                "RSA sunucu anahtar çifti oluşturulmamış."
            )

        return self._private_key.decrypt(
            client_response_bytes,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

