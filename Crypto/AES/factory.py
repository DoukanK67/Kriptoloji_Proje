"""Shared AES-128-CBC factory and backend comparison helpers."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass

from Crypto.AES.library_aes import LibraryAESCipher
from Crypto.AES.manual_aes import ManualAESCipher
from Crypto.interfaces import SymmetricCipher, validate_aes_inputs
from protocol import AES_IV_SIZE

AES_MODES = frozenset({"library", "manual"})


@dataclass(frozen=True)
class AESBackendComparison:
    """Correctness and single-pass timing comparison between manual and library AES."""

    plaintext_bytes: int
    ciphertext_bytes: int
    ciphertext_match: bool
    cross_decrypt_match: bool
    manual_encrypt_ms: float
    manual_decrypt_ms: float
    library_encrypt_ms: float
    library_decrypt_ms: float


def get_aes_cipher(mode: str = "library") -> SymmetricCipher:
    """Return a SymmetricCipher instance for the requested AES backend mode."""
    if not isinstance(mode, str):
        raise ValueError(f"mode must be one of {sorted(AES_MODES)}")
    normalized = mode.strip().lower()
    if normalized == "library":
        return LibraryAESCipher()
    if normalized == "manual":
        return ManualAESCipher()
    raise ValueError(f"Unsupported AES mode {mode!r}; expected one of {sorted(AES_MODES)}")


def compare_aes_backends(
    plaintext: bytes,
    key: bytes,
    iv: bytes | None = None,
) -> AESBackendComparison:
    """Encrypt/decrypt identical inputs with ManualAESCipher and LibraryAESCipher."""
    if not isinstance(plaintext, (bytes, bytearray)):
        raise TypeError("plaintext must be bytes or bytearray")
    validate_aes_inputs(key, iv)

    data = bytes(plaintext)
    key_bytes = bytes(key)
    iv_bytes = os.urandom(AES_IV_SIZE) if iv is None else bytes(iv)

    manual_cipher = ManualAESCipher()
    library_cipher = LibraryAESCipher()

    t0 = time.perf_counter()
    _, manual_ct = manual_cipher.encrypt(data, key_bytes, iv=iv_bytes)
    t1 = time.perf_counter()
    manual_pt = manual_cipher.decrypt(manual_ct, key_bytes, iv_bytes)
    t2 = time.perf_counter()

    t3 = time.perf_counter()
    _, library_ct = library_cipher.encrypt(data, key_bytes, iv=iv_bytes)
    t4 = time.perf_counter()
    library_pt = library_cipher.decrypt(library_ct, key_bytes, iv_bytes)
    t5 = time.perf_counter()

    cross_manual_to_lib = library_cipher.decrypt(manual_ct, key_bytes, iv_bytes) == data
    cross_lib_to_manual = manual_cipher.decrypt(library_ct, key_bytes, iv_bytes) == data

    return AESBackendComparison(
        plaintext_bytes=len(data),
        ciphertext_bytes=len(manual_ct),
        ciphertext_match=(manual_ct == library_ct),
        cross_decrypt_match=(
            manual_pt == data
            and library_pt == data
            and cross_manual_to_lib
            and cross_lib_to_manual
        ),
        manual_encrypt_ms=(t1 - t0) * 1000.0,
        manual_decrypt_ms=(t2 - t1) * 1000.0,
        library_encrypt_ms=(t4 - t3) * 1000.0,
        library_decrypt_ms=(t5 - t4) * 1000.0,
    )
