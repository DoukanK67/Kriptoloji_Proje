"""Unit tests for Server.router.MessageRouter and payload crypto helpers."""

from __future__ import annotations

import os
import unittest

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from Crypto.interfaces import SymmetricCipher
from Server.handshake import SERVER_SENDER_ID
from Server.registry import CryptoRegistry
from Server.router import MessageRouter, parse_iv_hex
from Server.session_manager import SessionManager
from protocol import (
    KeyExchangeAlgorithm,
    PacketHeader,
    PacketType,
    SecurityMode,
    recv_packet,
)


class _TestAESCipher(SymmetricCipher):
    """Test-only library AES-128-CBC cipher implementing SymmetricCipher."""

    cipher_name = "TEST-AES-128-CBC"

    def encrypt(self, plaintext: bytes, key: bytes, iv: bytes | None = None) -> tuple[bytes, bytes]:
        used_iv = iv if iv is not None else os.urandom(16)
        padder = padding.PKCS7(128).padder()
        padded = padder.update(plaintext) + padder.finalize()
        encryptor = Cipher(algorithms.AES(key), modes.CBC(used_iv)).encryptor()
        return used_iv, encryptor.update(padded) + encryptor.finalize()

    def decrypt(self, ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
        decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        return unpadder.update(padded) + unpadder.finalize()


class _MemorySocket:
    """In-memory socket stub capturing server-emitted frames."""

    def __init__(self) -> None:
        self._buffer = bytearray()

    def sendall(self, data: bytes) -> None:
        self._buffer.extend(data)

    def recv(self, num_bytes: int) -> bytes:
        if not self._buffer:
            return b""
        take = min(num_bytes, len(self._buffer))
        chunk = bytes(self._buffer[:take])
        del self._buffer[:take]
        return chunk


class TestMessageRouter(unittest.TestCase):
    """Verify UNSAFE forwarding, SAFE decrypt/re-encrypt routing, and error paths."""

    def setUp(self) -> None:
        self.logs: list[str] = []
        self.sessions = SessionManager(max_clients=4)
        self.registry = CryptoRegistry()
        self.registry.register_cipher("library", _TestAESCipher)
        self.router = MessageRouter(
            self.sessions,
            self.registry,
            aes_mode="library",
            log_fn=self.logs.append,
        )
        self.sock_a = _MemorySocket()
        self.sock_b = _MemorySocket()
        self.sessions.register_session("client_a", self.sock_a)  # type: ignore[arg-type]
        self.sessions.register_session("client_b", self.sock_b)  # type: ignore[arg-type]

    def test_parse_iv_hex_validation(self) -> None:
        valid = parse_iv_hex("00" * 16)
        self.assertEqual(len(valid), 16)
        with self.assertRaises(ValueError):
            parse_iv_hex("")
        with self.assertRaises(ValueError):
            parse_iv_hex("zz" * 16)
        with self.assertRaises(ValueError):
            parse_iv_hex("00" * 8)

    def test_unsafe_text_logs_forwards_and_acks(self) -> None:
        hdr = PacketHeader(
            packet_type=PacketType.TEXT.value,
            mode=SecurityMode.UNSAFE.value,
            sender_id="client_a",
            target_id="client_b",
        )
        self.assertTrue(self.router.handle_text(hdr, b"hello world", "client_a"))

        fwd_hdr, fwd_payload, _ = recv_packet(self.sock_b)  # type: ignore[arg-type]
        ack_hdr, _, _ = recv_packet(self.sock_a)  # type: ignore[arg-type]

        self.assertEqual(fwd_hdr.mode, SecurityMode.UNSAFE.value)
        self.assertEqual(fwd_hdr.sender_id, "client_a")
        self.assertEqual(fwd_payload, b"hello world")
        self.assertEqual(ack_hdr.packet_type, PacketType.ACK.value)
        self.assertIn("[UNSAFE] client_a -> client_b: hello world", self.logs)

    def test_safe_text_decrypts_logs_and_reencrypts_for_target_key(self) -> None:
        key_a = b"A" * 16
        key_b = b"B" * 16
        self.sessions.activate_session_key("client_a", KeyExchangeAlgorithm.RSA_2048.value, key_a)
        self.sessions.activate_session_key("client_b", KeyExchangeAlgorithm.KYBER_768.value, key_b)

        aes = _TestAESCipher()
        iv_in, ct_in = aes.encrypt(b"confidential text", key_a)

        hdr = PacketHeader(
            packet_type=PacketType.TEXT.value,
            mode=SecurityMode.SAFE.value,
            algorithm=KeyExchangeAlgorithm.RSA_2048.value,
            sender_id="client_a",
            target_id="client_b",
            iv_hex=iv_in.hex(),
        )
        self.assertTrue(self.router.handle_text(hdr, ct_in, "client_a"))

        fwd_hdr, fwd_ct, _ = recv_packet(self.sock_b)  # type: ignore[arg-type]
        ack_hdr, _, _ = recv_packet(self.sock_a)  # type: ignore[arg-type]

        self.assertEqual(fwd_hdr.mode, SecurityMode.SAFE.value)
        self.assertEqual(fwd_hdr.algorithm, KeyExchangeAlgorithm.KYBER_768.value)
        self.assertNotEqual(fwd_ct, ct_in)
        self.assertEqual(ack_hdr.packet_type, PacketType.ACK.value)

        recovered = aes.decrypt(fwd_ct, key_b, bytes.fromhex(fwd_hdr.iv_hex))
        self.assertEqual(recovered, b"confidential text")
        self.assertIn("[SAFE] client_a -> client_b: confidential text", self.logs)

    def test_mixed_mode_safe_sender_to_unsafe_receiver(self) -> None:
        key_a = b"A" * 16
        self.sessions.activate_session_key("client_a", KeyExchangeAlgorithm.ECDH.value, key_a)
        iv_in, ct_in = _TestAESCipher().encrypt(b"mixed mode text", key_a)

        hdr = PacketHeader(
            packet_type=PacketType.TEXT.value,
            mode=SecurityMode.SAFE.value,
            algorithm=KeyExchangeAlgorithm.ECDH.value,
            sender_id="client_a",
            target_id="client_b",
            iv_hex=iv_in.hex(),
        )
        self.assertTrue(self.router.handle_text(hdr, ct_in, "client_a"))

        fwd_hdr, fwd_payload, _ = recv_packet(self.sock_b)  # type: ignore[arg-type]
        self.assertEqual(fwd_hdr.mode, SecurityMode.UNSAFE.value)
        self.assertEqual(fwd_hdr.iv_hex, "")
        self.assertEqual(fwd_payload, b"mixed mode text")

    def test_server_target_logs_and_acks_without_forwarding(self) -> None:
        hdr = PacketHeader(
            packet_type=PacketType.TEXT.value,
            mode=SecurityMode.UNSAFE.value,
            sender_id="client_a",
            target_id=SERVER_SENDER_ID,
        )
        self.assertTrue(self.router.handle_text(hdr, b"ping server", "client_a"))
        ack_hdr, _, _ = recv_packet(self.sock_a)  # type: ignore[arg-type]
        self.assertEqual(ack_hdr.packet_type, PacketType.ACK.value)
        self.assertIn("[UNSAFE] client_a -> SERVER: ping server", self.logs)

    def test_error_on_offline_target_missing_iv_or_missing_session_key(self) -> None:
        # Offline target
        offline_hdr = PacketHeader(
            packet_type=PacketType.TEXT.value,
            mode=SecurityMode.UNSAFE.value,
            sender_id="client_a",
            target_id="offline_user",
        )
        self.assertFalse(self.router.handle_text(offline_hdr, b"hi", "client_a"))
        err1, _, _ = recv_packet(self.sock_a)  # type: ignore[arg-type]
        self.assertEqual(err1.packet_type, PacketType.ERROR.value)

        # SAFE packet from client without active AES key
        no_key_hdr = PacketHeader(
            packet_type=PacketType.TEXT.value,
            mode=SecurityMode.SAFE.value,
            algorithm=KeyExchangeAlgorithm.RSA_2048.value,
            sender_id="client_a",
            target_id="client_b",
            iv_hex="00" * 16,
        )
        self.assertFalse(self.router.handle_text(no_key_hdr, b"ciphertext", "client_a"))
        err2, _, _ = recv_packet(self.sock_a)  # type: ignore[arg-type]
        self.assertEqual(err2.packet_type, PacketType.ERROR.value)

        # SAFE packet with invalid IV
        self.sessions.activate_session_key("client_a", KeyExchangeAlgorithm.RSA_2048.value, b"A" * 16)
        bad_iv_hdr = PacketHeader(
            packet_type=PacketType.TEXT.value,
            mode=SecurityMode.SAFE.value,
            algorithm=KeyExchangeAlgorithm.RSA_2048.value,
            sender_id="client_a",
            target_id="client_b",
            iv_hex="bad",
        )
        self.assertFalse(self.router.handle_text(bad_iv_hdr, b"ciphertext", "client_a"))
        err3, _, _ = recv_packet(self.sock_a)  # type: ignore[arg-type]
        self.assertEqual(err3.packet_type, PacketType.ERROR.value)


if __name__ == "__main__":
    unittest.main()
