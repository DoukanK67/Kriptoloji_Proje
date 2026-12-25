"""Unit tests for Server.handshake.HandshakeHandler."""

from __future__ import annotations

import hashlib
import unittest

from Crypto.interfaces import KeyExchangeProvider
from Server.handshake import HandshakeHandler, SERVER_SENDER_ID
from Server.registry import CryptoRegistry
from Server.session_manager import SessionManager
from protocol import (
    KeyExchangeAlgorithm,
    PacketHeader,
    PacketType,
    SecurityMode,
    recv_packet,
)


class _MemorySocket:
    """In-memory socket stub supporting sequential packet reads."""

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


class _DeterministicKex(KeyExchangeProvider):
    """Deterministic Server-first KEX stub verifying exact wire handshake flow."""

    algorithm_name = KeyExchangeAlgorithm.RSA_2048.value

    def __init__(self) -> None:
        self._server_secret = b"server-rsa-private-seed"

    def server_initiate(self) -> bytes:
        return b"server-public-rsa-2048"

    def client_respond(self, server_public_bytes: bytes) -> tuple[bytes, bytes]:
        if server_public_bytes != b"server-public-rsa-2048":
            raise ValueError("Unexpected server public key")
        aes_key = hashlib.sha256(b"session-key-material").digest()[:16]
        return b"rsa-oaep-wrapped-key", aes_key

    def server_finalize(self, client_response_bytes: bytes) -> bytes:
        if client_response_bytes != b"rsa-oaep-wrapped-key":
            raise ValueError("Decryption failed for tampered ciphertext")
        return hashlib.sha256(b"session-key-material").digest()[:16]


class TestHandshakeHandler(unittest.TestCase):
    """Verify registration, SAFE handshake completion, and error rejection paths."""

    def setUp(self) -> None:
        self.sessions = SessionManager(max_clients=4)
        self.registry = CryptoRegistry()
        self.registry.register_kex(KeyExchangeAlgorithm.RSA_2048.value, _DeterministicKex)
        self.handler = HandshakeHandler(self.sessions, self.registry)

    def _register(self, client_id: str) -> _MemorySocket:
        sock = _MemorySocket()
        hdr = PacketHeader(packet_type=PacketType.REGISTER.value, sender_id=client_id)
        session = self.handler.handle_register(hdr, sock)  # type: ignore[arg-type]
        self.assertIsNotNone(session)
        ack_hdr, _, _ = recv_packet(sock)  # type: ignore[arg-type]
        self.assertEqual(ack_hdr.packet_type, PacketType.REGISTER_ACK.value)
        self.assertEqual(ack_hdr.sender_id, SERVER_SENDER_ID)
        self.assertIn(client_id, ack_hdr.extra["online_clients"])
        return sock

    def test_register_rejects_duplicate_and_empty_ids(self) -> None:
        self._register("client_1")

        dup_sock = _MemorySocket()
        dup_session = self.handler.handle_register(
            PacketHeader(packet_type=PacketType.REGISTER.value, sender_id="client_1"),
            dup_sock,  # type: ignore[arg-type]
        )
        self.assertIsNone(dup_session)
        err_hdr, _, _ = recv_packet(dup_sock)  # type: ignore[arg-type]
        self.assertEqual(err_hdr.packet_type, PacketType.ERROR.value)

        empty_sock = _MemorySocket()
        empty_session = self.handler.handle_register(
            PacketHeader(packet_type=PacketType.REGISTER.value, sender_id="   "),
            empty_sock,  # type: ignore[arg-type]
        )
        self.assertIsNone(empty_session)
        empty_err, _, _ = recv_packet(empty_sock)  # type: ignore[arg-type]
        self.assertEqual(empty_err.packet_type, PacketType.ERROR.value)

    def test_full_safe_handshake_and_unsafe_reset(self) -> None:
        sock = self._register("client_1")

        init_hdr = PacketHeader(
            packet_type=PacketType.HANDSHAKE_INIT.value,
            mode=SecurityMode.SAFE.value,
            algorithm=KeyExchangeAlgorithm.RSA_2048.value,
            sender_id="client_1",
        )
        self.assertTrue(self.handler.handle_packet(init_hdr, b"", "client_1"))
        resp_hdr, server_pub, _ = recv_packet(sock)  # type: ignore[arg-type]
        self.assertEqual(resp_hdr.packet_type, PacketType.HANDSHAKE_RESPONSE.value)

        client_ct, client_key = _DeterministicKex().client_respond(server_pub)
        comp_hdr = PacketHeader(
            packet_type=PacketType.HANDSHAKE_COMPLETE.value,
            mode=SecurityMode.SAFE.value,
            algorithm=KeyExchangeAlgorithm.RSA_2048.value,
            sender_id="client_1",
        )
        self.assertTrue(self.handler.handle_packet(comp_hdr, client_ct, "client_1"))
        ack_hdr, _, _ = recv_packet(sock)  # type: ignore[arg-type]
        self.assertEqual(ack_hdr.packet_type, PacketType.ACK.value)
        self.assertEqual(ack_hdr.mode, SecurityMode.SAFE.value)

        session = self.sessions.get_session("client_1")
        assert session is not None
        self.assertEqual(session.mode, SecurityMode.SAFE.value)
        self.assertEqual(session.aes_key, client_key)

        unsafe_hdr = PacketHeader(
            packet_type=PacketType.HANDSHAKE_INIT.value,
            mode=SecurityMode.UNSAFE.value,
            algorithm=KeyExchangeAlgorithm.NONE.value,
            sender_id="client_1",
        )
        self.assertTrue(self.handler.handle_packet(unsafe_hdr, b"", "client_1"))
        unsafe_ack, _, _ = recv_packet(sock)  # type: ignore[arg-type]
        self.assertEqual(unsafe_ack.packet_type, PacketType.ACK.value)
        self.assertEqual(unsafe_ack.mode, SecurityMode.UNSAFE.value)
        self.assertIsNone(session.aes_key)

    def test_rejects_unavailable_algorithm_and_out_of_order_packets(self) -> None:
        sock = self._register("client_1")

        # Unavailable algorithm -> ERROR
        bad_alg_hdr = PacketHeader(
            packet_type=PacketType.HANDSHAKE_INIT.value,
            mode=SecurityMode.SAFE.value,
            algorithm=KeyExchangeAlgorithm.KYBER_768.value,
            sender_id="client_1",
        )
        self.assertFalse(self.handler.handle_packet(bad_alg_hdr, b"", "client_1"))
        err1, _, _ = recv_packet(sock)  # type: ignore[arg-type]
        self.assertEqual(err1.packet_type, PacketType.ERROR.value)

        # HANDSHAKE_COMPLETE without INIT -> ERROR
        comp_hdr = PacketHeader(
            packet_type=PacketType.HANDSHAKE_COMPLETE.value,
            mode=SecurityMode.SAFE.value,
            algorithm=KeyExchangeAlgorithm.RSA_2048.value,
            sender_id="client_1",
        )
        self.assertFalse(self.handler.handle_packet(comp_hdr, b"rsa-oaep-wrapped-key", "client_1"))
        err2, _, _ = recv_packet(sock)  # type: ignore[arg-type]
        self.assertEqual(err2.packet_type, PacketType.ERROR.value)

        # Unsupported packet type -> ERROR
        bad_type_hdr = PacketHeader(
            packet_type=PacketType.TEXT.value,
            sender_id="client_1",
        )
        self.assertFalse(self.handler.handle_packet(bad_type_hdr, b"hi", "client_1"))
        err3, _, _ = recv_packet(sock)  # type: ignore[arg-type]
        self.assertEqual(err3.packet_type, PacketType.ERROR.value)

    def test_rejects_algorithm_mismatch_and_tampered_payload(self) -> None:
        sock = self._register("client_1")
        init_hdr = PacketHeader(
            packet_type=PacketType.HANDSHAKE_INIT.value,
            mode=SecurityMode.SAFE.value,
            algorithm=KeyExchangeAlgorithm.RSA_2048.value,
            sender_id="client_1",
        )

        # Algorithm mismatch clears pending state
        self.assertTrue(self.handler.handle_packet(init_hdr, b"", "client_1"))
        recv_packet(sock)  # type: ignore[arg-type]
        mismatch_hdr = PacketHeader(
            packet_type=PacketType.HANDSHAKE_COMPLETE.value,
            mode=SecurityMode.SAFE.value,
            algorithm=KeyExchangeAlgorithm.ECDH.value,
            sender_id="client_1",
        )
        self.assertFalse(self.handler.handle_packet(mismatch_hdr, b"rsa-oaep-wrapped-key", "client_1"))
        err_mismatch, _, _ = recv_packet(sock)  # type: ignore[arg-type]
        self.assertEqual(err_mismatch.packet_type, PacketType.ERROR.value)
        session = self.sessions.get_session("client_1")
        assert session is not None
        self.assertIsNone(session.pending_kex)

        # Tampered payload clears pending state
        self.assertTrue(self.handler.handle_packet(init_hdr, b"", "client_1"))
        recv_packet(sock)  # type: ignore[arg-type]
        tampered_hdr = PacketHeader(
            packet_type=PacketType.HANDSHAKE_COMPLETE.value,
            mode=SecurityMode.SAFE.value,
            algorithm=KeyExchangeAlgorithm.RSA_2048.value,
            sender_id="client_1",
        )
        self.assertFalse(self.handler.handle_packet(tampered_hdr, b"bad-ct", "client_1"))
        err_tamper, _, _ = recv_packet(sock)  # type: ignore[arg-type]
        self.assertEqual(err_tamper.packet_type, PacketType.ERROR.value)
        self.assertIsNone(session.pending_kex)
        self.assertIsNone(session.aes_key)


if __name__ == "__main__":
    unittest.main()
