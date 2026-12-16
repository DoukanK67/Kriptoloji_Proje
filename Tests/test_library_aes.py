"""Unit tests for LibraryAESCipher, shared AES factory, and backend comparison."""

from __future__ import annotations

import os
import unittest

from Crypto.AES import (
    AESBackendComparison,
    LibraryAESCipher,
    ManualAESCipher,
    compare_aes_backends,
    get_aes_cipher,
)
from Crypto.interfaces import SymmetricCipher
from protocol import AES_IV_SIZE, PDF_CHUNK_SIZE


class TestLibraryAESCipher(unittest.TestCase):
    """Verify LibraryAESCipher behavior against SymmetricCipher contract and NIST vectors."""

    def setUp(self) -> None:
        self.cipher = LibraryAESCipher()

    def test_implements_symmetric_cipher_contract(self) -> None:
        self.assertIsInstance(self.cipher, SymmetricCipher)
        self.assertTrue(self.cipher.cipher_name)

    def test_nist_sp_800_38a_cbc_aes128_vector(self) -> None:
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        plaintext = bytes.fromhex(
            "6bc1bee22e409f96e93d7e117393172a"
            "ae2d8a571e03ac9c9eb76fac45af8e51"
            "30c81c46a35ce411e5fbc1191a0a52ef"
            "f69f2445df4f9b17ad2b417be66c3710"
        )
        expected_first_four_blocks = bytes.fromhex(
            "7649abac8119b246cee98e9b12e9197d"
            "5086cb9b507219ee95db113a917678b2"
            "73bed6b8e3c1743b7116e69e22229516"
            "3ff1caa1681fac09120eca307586e1a7"
        )

        returned_iv, ciphertext = self.cipher.encrypt(plaintext, key, iv=iv)
        self.assertEqual(returned_iv, iv)
        self.assertEqual(ciphertext[:64], expected_first_four_blocks)
        self.assertEqual(self.cipher.decrypt(ciphertext, key, iv), plaintext)

    def test_random_iv_generation_and_roundtrip(self) -> None:
        key = os.urandom(16)
        plaintext = b"Secure communication test payload"
        iv_1, ct_1 = self.cipher.encrypt(plaintext, key)
        iv_2, ct_2 = self.cipher.encrypt(plaintext, key)

        self.assertEqual(len(iv_1), AES_IV_SIZE)
        self.assertNotEqual(iv_1, iv_2)
        self.assertNotEqual(ct_1, ct_2)
        self.assertEqual(self.cipher.decrypt(ct_1, key, iv_1), plaintext)
        self.assertEqual(self.cipher.decrypt(ct_2, key, iv_2), plaintext)

    def test_rejects_invalid_inputs(self) -> None:
        valid_key = b"K" * 16
        valid_iv = b"I" * 16

        with self.assertRaises(ValueError):
            self.cipher.encrypt(b"hello", b"short-key", valid_iv)
        with self.assertRaises(ValueError):
            self.cipher.encrypt(b"hello", valid_key, b"short-iv")
        with self.assertRaises(ValueError):
            self.cipher.decrypt(b"", valid_key, valid_iv)
        with self.assertRaises(ValueError):
            self.cipher.decrypt(b"not-block-aligned", valid_key, valid_iv)
        with self.assertRaises(TypeError):
            self.cipher.encrypt("not-bytes", valid_key, valid_iv)  # type: ignore[arg-type]

        _, ct = self.cipher.encrypt(b"tamper-check", valid_key, valid_iv)
        tampered = bytearray(ct)
        tampered[-1] ^= 0xFF
        with self.assertRaises(ValueError):
            self.cipher.decrypt(bytes(tampered), valid_key, valid_iv)


class TestAESFactoryAndComparison(unittest.TestCase):
    """Verify get_aes_cipher factory and manual-vs-library comparison helper."""

    def test_get_aes_cipher_returns_expected_backends(self) -> None:
        self.assertIsInstance(get_aes_cipher(), LibraryAESCipher)
        self.assertIsInstance(get_aes_cipher("library"), LibraryAESCipher)
        self.assertIsInstance(get_aes_cipher("manual"), ManualAESCipher)
        self.assertIsInstance(get_aes_cipher("  MANUAL "), ManualAESCipher)

    def test_get_aes_cipher_rejects_unknown_mode(self) -> None:
        with self.assertRaises(ValueError):
            get_aes_cipher("aes-256")
        with self.assertRaises(ValueError):
            get_aes_cipher(None)  # type: ignore[arg-type]

    def test_compare_aes_backends_matches_across_payload_sizes(self) -> None:
        key = os.urandom(16)
        samples = [
            b"",
            b"Merhaba TCP!",
            b"0123456789abcdef",
            os.urandom(PDF_CHUNK_SIZE),
            os.urandom(PDF_CHUNK_SIZE + 19),
        ]

        for sample in samples:
            result = compare_aes_backends(sample, key)
            self.assertIsInstance(result, AESBackendComparison)
            self.assertEqual(result.plaintext_bytes, len(sample))
            self.assertTrue(result.ciphertext_match)
            self.assertTrue(result.cross_decrypt_match)
            self.assertGreaterEqual(result.manual_encrypt_ms, 0.0)
            self.assertGreaterEqual(result.library_encrypt_ms, 0.0)


if __name__ == "__main__":
    unittest.main()
