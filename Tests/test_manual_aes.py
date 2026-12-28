"""Unit tests and NIST test vectors for the from-scratch AES-128-CBC implementation."""

from __future__ import annotations

import os
import unittest

from cryptography.hazmat.primitives import padding as crypto_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from Crypto.AES import (
    INV_S_BOX,
    S_BOX,
    ManualAESCipher,
    decrypt_block,
    encrypt_block,
    key_expansion,
    pkcs7_pad,
    pkcs7_unpad,
)
from Crypto.interfaces import SymmetricCipher
from protocol import AES_BLOCK_SIZE, AES_IV_SIZE, PDF_CHUNK_SIZE


def _reference_aes_cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    """Encrypt using Python cryptography library as an independent reference oracle."""
    padder = crypto_padding.PKCS7(AES_BLOCK_SIZE * 8).padder()
    padded = padder.update(plaintext) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def _reference_aes_cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    """Decrypt using Python cryptography library as an independent reference oracle."""
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = crypto_padding.PKCS7(AES_BLOCK_SIZE * 8).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


class TestManualAESCore(unittest.TestCase):
    """Verify S-Box bijection, key expansion, and NIST FIPS-197 block vectors."""

    def test_sbox_and_inverse_sbox_are_bijections(self) -> None:
        self.assertEqual(len(S_BOX), 256)
        self.assertEqual(len(INV_S_BOX), 256)
        self.assertEqual(set(S_BOX), set(range(256)))
        self.assertEqual(set(INV_S_BOX), set(range(256)))
        for value in range(256):
            self.assertEqual(INV_S_BOX[S_BOX[value]], value)
            self.assertEqual(S_BOX[INV_S_BOX[value]], value)

    def test_nist_fips_197_appendix_b_vector(self) -> None:
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        plaintext = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
        expected_ciphertext = bytes.fromhex("3925841d02dc09fbdc118597196a0b32")

        round_keys = key_expansion(key)
        self.assertEqual(len(round_keys), 11)

        ciphertext = encrypt_block(plaintext, round_keys)
        self.assertEqual(ciphertext, expected_ciphertext)
        self.assertEqual(decrypt_block(ciphertext, round_keys), plaintext)

    def test_nist_fips_197_appendix_c1_vector_and_key_schedule(self) -> None:
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
        expected_ciphertext = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")

        round_keys = key_expansion(key)
        self.assertEqual(round_keys[0], key)
        self.assertEqual(round_keys[1], bytes.fromhex("d6aa74fdd2af72fadaa678f1d6ab76fe"))
        self.assertEqual(round_keys[10], bytes.fromhex("13111d7fe3944a17f307a78b4d2b30c5"))

        ciphertext = encrypt_block(plaintext, round_keys)
        self.assertEqual(ciphertext, expected_ciphertext)
        self.assertEqual(decrypt_block(ciphertext, round_keys), plaintext)


class TestPKCS7Padding(unittest.TestCase):
    """Verify PKCS#7 padding and unpadding across edge cases."""

    def test_padding_lengths_and_roundtrip(self) -> None:
        for length in (0, 1, 15, 16, 17, 31, 32):
            data = os.urandom(length)
            padded = pkcs7_pad(data, AES_BLOCK_SIZE)
            self.assertEqual(len(padded) % AES_BLOCK_SIZE, 0)
            self.assertGreater(len(padded), len(data))
            self.assertEqual(pkcs7_unpad(padded, AES_BLOCK_SIZE), data)

    def test_unpad_rejects_corrupted_padding(self) -> None:
        with self.assertRaises(ValueError):
            pkcs7_unpad(b"", AES_BLOCK_SIZE)
        with self.assertRaises(ValueError):
            pkcs7_unpad(b"short", AES_BLOCK_SIZE)
        with self.assertRaises(ValueError):
            pkcs7_unpad(b"\x00" * 16, AES_BLOCK_SIZE)
        with self.assertRaises(ValueError):
            pkcs7_unpad(b"A" * 15 + b"\x11", AES_BLOCK_SIZE)
        with self.assertRaises(ValueError):
            pkcs7_unpad(b"A" * 13 + b"\x01\x02\x03", AES_BLOCK_SIZE)


class TestManualAESCipherCBC(unittest.TestCase):
    """Verify SymmetricCipher contract, SP 800-38A CBC vectors, and reference compatibility."""

    def setUp(self) -> None:
        self.cipher = ManualAESCipher()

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
        self.assertEqual(ciphertext, _reference_aes_cbc_encrypt(plaintext, key, iv))
        self.assertEqual(self.cipher.decrypt(ciphertext, key, iv), plaintext)

    def test_cross_compatibility_with_cryptography_oracle(self) -> None:
        key = os.urandom(16)
        samples = [
            b"",
            b"a",
            b"Merhaba Kriptoloji!",
            b"0123456789abcdef",
            b"0123456789abcdef" + b"X",
            os.urandom(PDF_CHUNK_SIZE),
            os.urandom(PDF_CHUNK_SIZE + 13),
        ]

        for sample in samples:
            iv, manual_ct = self.cipher.encrypt(sample, key)
            self.assertEqual(len(iv), AES_IV_SIZE)
            self.assertEqual(manual_ct, _reference_aes_cbc_encrypt(sample, key, iv))
            self.assertEqual(_reference_aes_cbc_decrypt(manual_ct, key, iv), sample)

            ref_iv = os.urandom(AES_IV_SIZE)
            ref_ct = _reference_aes_cbc_encrypt(sample, key, ref_iv)
            self.assertEqual(self.cipher.decrypt(ref_ct, key, ref_iv), sample)

    def test_random_iv_generation_differs_between_calls(self) -> None:
        key = os.urandom(16)
        plaintext = b"identical plaintext message"
        iv_1, ct_1 = self.cipher.encrypt(plaintext, key)
        iv_2, ct_2 = self.cipher.encrypt(plaintext, key)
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
            self.cipher.decrypt(b"not-16-bytes", valid_key, valid_iv)

        _, ct = self.cipher.encrypt(b"tamper-test", valid_key, valid_iv)
        tampered = bytearray(ct)
        tampered[-1] ^= 0xFF
        with self.assertRaises(ValueError):
            self.cipher.decrypt(bytes(tampered), valid_key, valid_iv)


if __name__ == "__main__":
    unittest.main()
