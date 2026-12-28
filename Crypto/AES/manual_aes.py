"""From-scratch AES-128 (FIPS-197) and CBC mode (NIST SP 800-38A) implementation."""

from __future__ import annotations

import os
from typing import Sequence

from Crypto.interfaces import SymmetricCipher, validate_aes_inputs
from protocol import AES_BLOCK_SIZE, AES_IV_SIZE, AES_KEY_SIZE

AES_128_NUM_ROUNDS = 10

# FIPS-197 Section 5.1.1: AES S-box
S_BOX: tuple[int, ...] = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)

# FIPS-197 Section 5.3.2: Inverse S-box
INV_S_BOX: tuple[int, ...] = (
    0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38, 0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB,
    0x7C, 0xE3, 0x39, 0x82, 0x9B, 0x2F, 0xFF, 0x87, 0x34, 0x8E, 0x43, 0x44, 0xC4, 0xDE, 0xE9, 0xCB,
    0x54, 0x7B, 0x94, 0x32, 0xA6, 0xC2, 0x23, 0x3D, 0xEE, 0x4C, 0x95, 0x0B, 0x42, 0xFA, 0xC3, 0x4E,
    0x08, 0x2E, 0xA1, 0x66, 0x28, 0xD9, 0x24, 0xB2, 0x76, 0x5B, 0xA2, 0x49, 0x6D, 0x8B, 0xD1, 0x25,
    0x72, 0xF8, 0xF6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xD4, 0xA4, 0x5C, 0xCC, 0x5D, 0x65, 0xB6, 0x92,
    0x6C, 0x70, 0x48, 0x50, 0xFD, 0xED, 0xB9, 0xDA, 0x5E, 0x15, 0x46, 0x57, 0xA7, 0x8D, 0x9D, 0x84,
    0x90, 0xD8, 0xAB, 0x00, 0x8C, 0xBC, 0xD3, 0x0A, 0xF7, 0xE4, 0x58, 0x05, 0xB8, 0xB3, 0x45, 0x06,
    0xD0, 0x2C, 0x1E, 0x8F, 0xCA, 0x3F, 0x0F, 0x02, 0xC1, 0xAF, 0xBD, 0x03, 0x01, 0x13, 0x8A, 0x6B,
    0x3A, 0x91, 0x11, 0x41, 0x4F, 0x67, 0xDC, 0xEA, 0x97, 0xF2, 0xCF, 0xCE, 0xF0, 0xB4, 0xE6, 0x73,
    0x96, 0xAC, 0x74, 0x22, 0xE7, 0xAD, 0x35, 0x85, 0xE2, 0xF9, 0x37, 0xE8, 0x1C, 0x75, 0xDF, 0x6E,
    0x47, 0xF1, 0x1A, 0x71, 0x1D, 0x29, 0xC5, 0x89, 0x6F, 0xB7, 0x62, 0x0E, 0xAA, 0x18, 0xBE, 0x1B,
    0xFC, 0x56, 0x3E, 0x4B, 0xC6, 0xD2, 0x79, 0x20, 0x9A, 0xDB, 0xC0, 0xFE, 0x78, 0xCD, 0x5A, 0xF4,
    0x1F, 0xDD, 0xA8, 0x33, 0x88, 0x07, 0xC7, 0x31, 0xB1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xEC, 0x5F,
    0x60, 0x51, 0x7F, 0xA9, 0x19, 0xB5, 0x4A, 0x0D, 0x2D, 0xE5, 0x7A, 0x9F, 0x93, 0xC9, 0x9C, 0xEF,
    0xA0, 0xE0, 0x3B, 0x4D, 0xAE, 0x2A, 0xF5, 0xB0, 0xC8, 0xEB, 0xBB, 0x3C, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2B, 0x04, 0x7E, 0xBA, 0x77, 0xD6, 0x26, 0xE1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0C, 0x7D,
)

# Round constants for AES-128 key schedule (rounds 1..10)
RCON: tuple[int, ...] = (
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36,
)


def _xtime(value: int) -> int:
    """Multiply a byte by x (0x02) in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1."""
    shifted = (value << 1) & 0xFF
    return shifted ^ 0x1B if (value & 0x80) else shifted


# Precomputed GF(2^8) multiplication tables used by MixColumns and InvMixColumns
_MUL2: tuple[int, ...] = tuple(_xtime(i) for i in range(256))
_MUL3: tuple[int, ...] = tuple(_MUL2[i] ^ i for i in range(256))
_MUL4: tuple[int, ...] = tuple(_MUL2[_MUL2[i]] for i in range(256))
_MUL8: tuple[int, ...] = tuple(_MUL2[_MUL4[i]] for i in range(256))
_MUL9: tuple[int, ...] = tuple(_MUL8[i] ^ i for i in range(256))
_MUL11: tuple[int, ...] = tuple(_MUL8[i] ^ _MUL2[i] ^ i for i in range(256))
_MUL13: tuple[int, ...] = tuple(_MUL8[i] ^ _MUL4[i] ^ i for i in range(256))
_MUL14: tuple[int, ...] = tuple(_MUL8[i] ^ _MUL4[i] ^ _MUL2[i] for i in range(256))


def _xor_bytes(a: Sequence[int], b: Sequence[int]) -> bytes:
    """XOR two equal-length byte sequences."""
    return bytes(x ^ y for x, y in zip(a, b))


def _require_block(block: bytes) -> None:
    """Validate that a block is a 16-byte bytes-like object."""
    if not isinstance(block, (bytes, bytearray)) or len(block) != AES_BLOCK_SIZE:
        raise ValueError(f"AES block must be exactly {AES_BLOCK_SIZE} bytes")


def key_expansion(key: bytes) -> list[bytes]:
    """Expand a 16-byte AES-128 key into 11 16-byte round keys (FIPS-197 Section 5.2)."""
    validate_aes_inputs(key)
    expanded = bytearray(key)
    for word_idx in range(4, 4 * (AES_128_NUM_ROUNDS + 1)):
        prev_start = (word_idx - 1) * 4
        w0, w1, w2, w3 = (
            expanded[prev_start],
            expanded[prev_start + 1],
            expanded[prev_start + 2],
            expanded[prev_start + 3],
        )
        if word_idx % 4 == 0:
            # RotWord + SubWord + Rcon
            w0, w1, w2, w3 = (
                S_BOX[w1] ^ RCON[word_idx // 4],
                S_BOX[w2],
                S_BOX[w3],
                S_BOX[w0],
            )
        base_start = (word_idx - 4) * 4
        expanded.extend((
            expanded[base_start] ^ w0,
            expanded[base_start + 1] ^ w1,
            expanded[base_start + 2] ^ w2,
            expanded[base_start + 3] ^ w3,
        ))
    return [bytes(expanded[i : i + AES_BLOCK_SIZE]) for i in range(0, len(expanded), AES_BLOCK_SIZE)]


def add_round_key(state: bytearray, round_key: bytes) -> None:
    """XOR the 16-byte AES state in-place with a 16-byte round key."""
    for idx in range(AES_BLOCK_SIZE):
        state[idx] ^= round_key[idx]


def sub_bytes(state: bytearray) -> None:
    """Apply the forward AES S-box to every byte in the state in-place."""
    for idx in range(AES_BLOCK_SIZE):
        state[idx] = S_BOX[state[idx]]


def inv_sub_bytes(state: bytearray) -> None:
    """Apply the inverse AES S-box to every byte in the state in-place."""
    for idx in range(AES_BLOCK_SIZE):
        state[idx] = INV_S_BOX[state[idx]]


def shift_rows(state: bytearray) -> None:
    """Cyclically shift rows of the column-major 4x4 state left (0, 1, 2, 3)."""
    # Row 1: indices 1, 5, 9, 13 -> shift left by 1
    state[1], state[5], state[9], state[13] = state[5], state[9], state[13], state[1]
    # Row 2: indices 2, 6, 10, 14 -> shift left by 2
    state[2], state[6], state[10], state[14] = state[10], state[14], state[2], state[6]
    # Row 3: indices 3, 7, 11, 15 -> shift left by 3
    state[3], state[7], state[11], state[15] = state[15], state[3], state[7], state[11]


def inv_shift_rows(state: bytearray) -> None:
    """Cyclically shift rows of the column-major 4x4 state right (0, 1, 2, 3)."""
    # Row 1: shift right by 1
    state[1], state[5], state[9], state[13] = state[13], state[1], state[5], state[9]
    # Row 2: shift right by 2
    state[2], state[6], state[10], state[14] = state[10], state[14], state[2], state[6]
    # Row 3: shift right by 3
    state[3], state[7], state[11], state[15] = state[7], state[11], state[15], state[3]


def mix_columns(state: bytearray) -> None:
    """Mix each 4-byte column using the FIPS-197 forward MixColumns matrix."""
    for col in range(0, AES_BLOCK_SIZE, 4):
        s0, s1, s2, s3 = state[col], state[col + 1], state[col + 2], state[col + 3]
        state[col] = _MUL2[s0] ^ _MUL3[s1] ^ s2 ^ s3
        state[col + 1] = s0 ^ _MUL2[s1] ^ _MUL3[s2] ^ s3
        state[col + 2] = s0 ^ s1 ^ _MUL2[s2] ^ _MUL3[s3]
        state[col + 3] = _MUL3[s0] ^ s1 ^ s2 ^ _MUL2[s3]


def inv_mix_columns(state: bytearray) -> None:
    """Mix each 4-byte column using the FIPS-197 inverse InvMixColumns matrix."""
    for col in range(0, AES_BLOCK_SIZE, 4):
        s0, s1, s2, s3 = state[col], state[col + 1], state[col + 2], state[col + 3]
        state[col] = _MUL14[s0] ^ _MUL11[s1] ^ _MUL13[s2] ^ _MUL9[s3]
        state[col + 1] = _MUL9[s0] ^ _MUL14[s1] ^ _MUL11[s2] ^ _MUL13[s3]
        state[col + 2] = _MUL13[s0] ^ _MUL9[s1] ^ _MUL14[s2] ^ _MUL11[s3]
        state[col + 3] = _MUL11[s0] ^ _MUL13[s1] ^ _MUL9[s2] ^ _MUL14[s3]


def encrypt_block(block: bytes, round_keys: Sequence[bytes]) -> bytes:
    """Encrypt a single 16-byte block with 11 expanded AES-128 round keys."""
    _require_block(block)
    if len(round_keys) != AES_128_NUM_ROUNDS + 1:
        raise ValueError(f"Expected {AES_128_NUM_ROUNDS + 1} round keys for AES-128")

    state = bytearray(block)
    add_round_key(state, round_keys[0])

    for round_idx in range(1, AES_128_NUM_ROUNDS):
        sub_bytes(state)
        shift_rows(state)
        mix_columns(state)
        add_round_key(state, round_keys[round_idx])

    sub_bytes(state)
    shift_rows(state)
    add_round_key(state, round_keys[AES_128_NUM_ROUNDS])
    return bytes(state)


def decrypt_block(block: bytes, round_keys: Sequence[bytes]) -> bytes:
    """Decrypt a single 16-byte block with 11 expanded AES-128 round keys."""
    _require_block(block)
    if len(round_keys) != AES_128_NUM_ROUNDS + 1:
        raise ValueError(f"Expected {AES_128_NUM_ROUNDS + 1} round keys for AES-128")

    state = bytearray(block)
    add_round_key(state, round_keys[AES_128_NUM_ROUNDS])

    for round_idx in range(AES_128_NUM_ROUNDS - 1, 0, -1):
        inv_shift_rows(state)
        inv_sub_bytes(state)
        add_round_key(state, round_keys[round_idx])
        inv_mix_columns(state)

    inv_shift_rows(state)
    inv_sub_bytes(state)
    add_round_key(state, round_keys[0])
    return bytes(state)


def pkcs7_pad(data: bytes, block_size: int = AES_BLOCK_SIZE) -> bytes:
    """Apply PKCS#7 padding to align `data` to a multiple of `block_size`."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes or bytearray")
    if block_size <= 0 or block_size > 255:
        raise ValueError("block_size must be between 1 and 255")
    pad_len = block_size - (len(data) % block_size)
    return bytes(data) + bytes([pad_len]) * pad_len


def pkcs7_unpad(padded_data: bytes, block_size: int = AES_BLOCK_SIZE) -> bytes:
    """Validate and remove PKCS#7 padding from `padded_data`."""
    if not isinstance(padded_data, (bytes, bytearray)):
        raise TypeError("padded_data must be bytes or bytearray")
    if block_size <= 0 or block_size > 255:
        raise ValueError("block_size must be between 1 and 255")
    if len(padded_data) == 0 or len(padded_data) % block_size != 0:
        raise ValueError("Padded data length must be a non-zero multiple of block_size")

    pad_len = padded_data[-1]
    if pad_len < 1 or pad_len > block_size:
        raise ValueError("Invalid PKCS#7 padding byte")

    expected_pad = bytes([pad_len]) * pad_len
    if bytes(padded_data[-pad_len:]) != expected_pad:
        raise ValueError("Corrupted PKCS#7 padding bytes")

    return bytes(padded_data[:-pad_len])


class ManualAESCipher(SymmetricCipher):
    """Pure-Python AES-128-CBC cipher with PKCS#7 padding implementing SymmetricCipher."""

    cipher_name = "AES-128-CBC (Manual)"

    def encrypt(self, plaintext: bytes, key: bytes, iv: bytes | None = None) -> tuple[bytes, bytes]:
        """Encrypt plaintext with AES-128-CBC; generate random 16-byte IV if omitted."""
        if not isinstance(plaintext, (bytes, bytearray)):
            raise TypeError("plaintext must be bytes or bytearray")
        validate_aes_inputs(key, iv)
        iv_bytes = os.urandom(AES_IV_SIZE) if iv is None else bytes(iv)

        round_keys = key_expansion(bytes(key))
        padded = pkcs7_pad(bytes(plaintext), AES_BLOCK_SIZE)

        ciphertext = bytearray()
        prev_block = iv_bytes
        for offset in range(0, len(padded), AES_BLOCK_SIZE):
            block = padded[offset : offset + AES_BLOCK_SIZE]
            xored = _xor_bytes(block, prev_block)
            encrypted = encrypt_block(xored, round_keys)
            ciphertext.extend(encrypted)
            prev_block = encrypted

        return iv_bytes, bytes(ciphertext)

    def decrypt(self, ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
        """Decrypt AES-128-CBC ciphertext and strip validated PKCS#7 padding."""
        if not isinstance(ciphertext, (bytes, bytearray)):
            raise TypeError("ciphertext must be bytes or bytearray")
        validate_aes_inputs(key, iv)
        if len(ciphertext) == 0 or len(ciphertext) % AES_BLOCK_SIZE != 0:
            raise ValueError(
                f"AES-128-CBC ciphertext length must be a non-zero multiple of {AES_BLOCK_SIZE} bytes"
            )

        round_keys = key_expansion(bytes(key))
        iv_bytes = bytes(iv)

        padded_plaintext = bytearray()
        prev_block = iv_bytes
        for offset in range(0, len(ciphertext), AES_BLOCK_SIZE):
            cipher_block = bytes(ciphertext[offset : offset + AES_BLOCK_SIZE])
            decrypted = decrypt_block(cipher_block, round_keys)
            padded_plaintext.extend(_xor_bytes(decrypted, prev_block))
            prev_block = cipher_block

        return pkcs7_unpad(bytes(padded_plaintext), AES_BLOCK_SIZE)
