"""Library-backed AES-128-CBC implementation using Python cryptography."""

from __future__ import annotations

import os

from cryptography.hazmat.primitives import padding as crypto_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from Crypto.interfaces import SymmetricCipher, validate_aes_inputs
from protocol import AES_BLOCK_SIZE, AES_IV_SIZE

_AES_BLOCK_BITS = AES_BLOCK_SIZE * 8


class LibraryAESCipher(SymmetricCipher):
    """Hardware-accelerated AES-128-CBC cipher with PKCS#7 padding."""

    cipher_name = "AES-128-CBC (Library)"

    def encrypt(self, plaintext: bytes, key: bytes, iv: bytes | None = None) -> tuple[bytes, bytes]:
        """Encrypt plaintext with AES-128-CBC; generate random 16-byte IV if omitted."""
        if not isinstance(plaintext, (bytes, bytearray)):
            raise TypeError("plaintext must be bytes or bytearray")
        validate_aes_inputs(key, iv)

        key_bytes = bytes(key)
        iv_bytes = os.urandom(AES_IV_SIZE) if iv is None else bytes(iv)

        padder = crypto_padding.PKCS7(_AES_BLOCK_BITS).padder()
        padded = padder.update(bytes(plaintext)) + padder.finalize()

        encryptor = Cipher(algorithms.AES(key_bytes), modes.CBC(iv_bytes)).encryptor()
        ciphertext = encryptor.update(padded) + encryptor.finalize()
        return iv_bytes, ciphertext

    def decrypt(self, ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
        """Decrypt AES-128-CBC ciphertext and strip validated PKCS#7 padding."""
        if not isinstance(ciphertext, (bytes, bytearray)):
            raise TypeError("ciphertext must be bytes or bytearray")
        validate_aes_inputs(key, iv)
        if len(ciphertext) == 0 or len(ciphertext) % AES_BLOCK_SIZE != 0:
            raise ValueError(
                f"AES-128-CBC ciphertext length must be a non-zero multiple of {AES_BLOCK_SIZE} bytes"
            )

        key_bytes = bytes(key)
        iv_bytes = bytes(iv)

        decryptor = Cipher(algorithms.AES(key_bytes), modes.CBC(iv_bytes)).decryptor()
        padded = decryptor.update(bytes(ciphertext)) + decryptor.finalize()

        unpadder = crypto_padding.PKCS7(_AES_BLOCK_BITS).unpadder()
        return unpadder.update(padded) + unpadder.finalize()
