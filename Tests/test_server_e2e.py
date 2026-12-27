"""End-to-end TCP integration tests for SecureCommunicationServer."""

from __future__ import annotations

import hashlib
import os
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from Crypto.interfaces import KeyExchangeProvider, SymmetricCipher
from Server import CryptoRegistry, SecureCommunicationServer, ServerConfig
from protocol import (
    KeyExchangeAlgorithm,
    PacketHeader,
    PacketType,
    SecurityMode,
    recv_packet,
    send_packet,
)


class _TestAESCipher(SymmetricCipher):
    """Test-only AES-128-CBC cipher implementing SymmetricCipher."""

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


class _UniqueKeyKexFactory:
    """Factory producing deterministic KEX providers with distinct per-session keys."""

    def __init__(self, algorithm_name: str) -> None:
        self._algorithm_name = algorithm_name
        self._lock = threading.Lock()
        self._counter = 0

    def __call__(self) -> KeyExchangeProvider:
        with self._lock:
            self._counter += 1
            seed = f"{self._algorithm_name}-{self._counter}".encode("utf-8")
        return _DeterministicSeedKex(self._algorithm_name, seed)


class _DeterministicSeedKex(KeyExchangeProvider):
    """Deterministic Server-first KEX stub deriving a unique AES-128 key from seed."""

    def __init__(self, algorithm_name: str, seed: bytes) -> None:
        self.algorithm_name = algorithm_name
        self._seed = seed

    def server_initiate(self) -> bytes:
        return b"pub:" + self._seed

    def client_respond(self, server_public_bytes: bytes) -> tuple[bytes, bytes]:
        if not server_public_bytes.startswith(b"pub:"):
            raise ValueError("Invalid server public bytes")
        seed = server_public_bytes[4:]
        aes_key = hashlib.sha256(seed + b":client").digest()[:16]
        return b"resp:" + seed, aes_key

    def server_finalize(self, client_response_bytes: bytes) -> bytes:
        expected = b"resp:" + self._seed
        if client_response_bytes != expected:
            raise ValueError("Unexpected client response bytes")
        return hashlib.sha256(self._seed + b":client").digest()[:16]


class TestServerEndToEnd(unittest.TestCase):
    """Verify full two-client TCP flows over localhost sockets."""

    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.received_dir = Path(self._tmp_dir.name)
        self.logs: list[str] = []
        self._open_sockets: list[socket.socket] = []

        self.registry = CryptoRegistry()
        self.registry.register_kex(
            KeyExchangeAlgorithm.RSA_2048.value,
            _UniqueKeyKexFactory(KeyExchangeAlgorithm.RSA_2048.value),
        )
        self.registry.register_kex(
            KeyExchangeAlgorithm.KYBER_768.value,
            _UniqueKeyKexFactory(KeyExchangeAlgorithm.KYBER_768.value),
        )
        self.registry.register_cipher("library", _TestAESCipher)

        config = ServerConfig(
            host="127.0.0.1",
            port=0,
            received_files_dir=self.received_dir,
            max_clients=4,
            socket_timeout=5.0,
            aes_mode="library",
        )
        self.server = SecureCommunicationServer(
            config=config,
            registry=self.registry,
            log_fn=self.logs.append,
        )
        self.host, self.port = self.server.start_in_background()

    def tearDown(self) -> None:
        for sock in self._open_sockets:
            try:
                sock.close()
            except OSError:
                pass
        self._open_sockets.clear()
        self.server.stop()
        self._tmp_dir.cleanup()

    def _connect_raw(self) -> socket.socket:
        sock = socket.create_connection((self.host, self.port), timeout=5.0)
        sock.settimeout(5.0)
        self._open_sockets.append(sock)
        return sock

    def _connect_and_register(self, client_id: str) -> socket.socket:
        sock = self._connect_raw()
        send_packet(
            sock,
            PacketHeader(packet_type=PacketType.REGISTER.value, sender_id=client_id),
        )
        ack_hdr, _, _ = recv_packet(sock)
        self.assertEqual(ack_hdr.packet_type, PacketType.REGISTER_ACK.value)
        self.assertIn(client_id, ack_hdr.extra["online_clients"])
        return sock

    def _perform_safe_handshake(
        self,
        sock: socket.socket,
        client_id: str,
        algorithm: str,
    ) -> bytes:
        send_packet(
            sock,
            PacketHeader(
                packet_type=PacketType.HANDSHAKE_INIT.value,
                mode=SecurityMode.SAFE.value,
                algorithm=algorithm,
                sender_id=client_id,
            ),
        )
        resp_hdr, server_pub, _ = recv_packet(sock)
        self.assertEqual(resp_hdr.packet_type, PacketType.HANDSHAKE_RESPONSE.value)
        self.assertEqual(resp_hdr.algorithm, algorithm)

        client_kex = _DeterministicSeedKex(algorithm, b"unused")
        client_reply, aes_key = client_kex.client_respond(server_pub)
        send_packet(
            sock,
            PacketHeader(
                packet_type=PacketType.HANDSHAKE_COMPLETE.value,
                mode=SecurityMode.SAFE.value,
                algorithm=algorithm,
                sender_id=client_id,
            ),
            client_reply,
        )
        ack_hdr, _, _ = recv_packet(sock)
        self.assertEqual(ack_hdr.packet_type, PacketType.ACK.value)
        self.assertEqual(ack_hdr.mode, SecurityMode.SAFE.value)
        self.assertEqual(ack_hdr.algorithm, algorithm)
        return aes_key

    def test_two_clients_unsafe_text_and_pdf_over_tcp(self) -> None:
        sock_a = self._connect_and_register("client_a")
        sock_b = self._connect_and_register("client_b")

        # UNSAFE text message
        send_packet(
            sock_a,
            PacketHeader(
                packet_type=PacketType.TEXT.value,
                mode=SecurityMode.UNSAFE.value,
                sender_id="client_a",
                target_id="client_b",
            ),
            b"plain e2e greeting",
        )
        fwd_hdr, fwd_payload, _ = recv_packet(sock_b)
        ack_hdr, _, _ = recv_packet(sock_a)
        self.assertEqual(fwd_hdr.packet_type, PacketType.TEXT.value)
        self.assertEqual(fwd_hdr.mode, SecurityMode.UNSAFE.value)
        self.assertEqual(fwd_payload, b"plain e2e greeting")
        self.assertEqual(ack_hdr.packet_type, PacketType.ACK.value)
        self.assertIn("[UNSAFE] client_a -> client_b: plain e2e greeting", self.logs)

        # UNSAFE 3-chunk PDF transfer
        raw_chunks = [b"%PDF-1.4\n", b"unsafe body chunk\n", b"%%EOF"]
        expected_pdf = b"".join(raw_chunks)
        send_packet(
            sock_a,
            PacketHeader(
                packet_type=PacketType.PDF_START.value,
                mode=SecurityMode.UNSAFE.value,
                sender_id="client_a",
                target_id="client_b",
                total_chunks=len(raw_chunks),
                filename="plain_doc.pdf",
            ),
        )
        for idx, chunk in enumerate(raw_chunks):
            send_packet(
                sock_a,
                PacketHeader(
                    packet_type=PacketType.PDF_CHUNK.value,
                    mode=SecurityMode.UNSAFE.value,
                    sender_id="client_a",
                    target_id="client_b",
                    chunk_index=idx,
                    total_chunks=len(raw_chunks),
                    filename="plain_doc.pdf",
                ),
                chunk,
            )
        send_packet(
            sock_a,
            PacketHeader(
                packet_type=PacketType.PDF_END.value,
                mode=SecurityMode.UNSAFE.value,
                sender_id="client_a",
                target_id="client_b",
                total_chunks=len(raw_chunks),
                filename="plain_doc.pdf",
            ),
        )

        pdf_start, _, _ = recv_packet(sock_b)
        self.assertEqual(pdf_start.packet_type, PacketType.PDF_START.value)
        self.assertEqual(pdf_start.filename, "plain_doc.pdf")

        received_chunks: list[bytes] = []
        for _ in range(len(raw_chunks)):
            c_hdr, c_payload, _ = recv_packet(sock_b)
            self.assertEqual(c_hdr.packet_type, PacketType.PDF_CHUNK.value)
            received_chunks.append(c_payload)
        pdf_end, _, _ = recv_packet(sock_b)
        pdf_ack, _, _ = recv_packet(sock_a)

        self.assertEqual(pdf_end.packet_type, PacketType.PDF_END.value)
        self.assertEqual(pdf_ack.packet_type, PacketType.ACK.value)
        self.assertEqual(b"".join(received_chunks), expected_pdf)
        self.assertEqual((self.received_dir / "plain_doc.pdf").read_bytes(), expected_pdf)

    def test_two_clients_safe_handshake_text_and_pdf_reencryption_over_tcp(self) -> None:
        sock_a = self._connect_and_register("client_a")
        sock_b = self._connect_and_register("client_b")

        key_a = self._perform_safe_handshake(sock_a, "client_a", KeyExchangeAlgorithm.RSA_2048.value)
        key_b = self._perform_safe_handshake(sock_b, "client_b", KeyExchangeAlgorithm.KYBER_768.value)
        self.assertNotEqual(key_a, key_b)

        aes = _TestAESCipher()

        # SAFE text re-encryption
        iv_in, ct_in = aes.encrypt(b"top secret tcp text", key_a)
        send_packet(
            sock_a,
            PacketHeader(
                packet_type=PacketType.TEXT.value,
                mode=SecurityMode.SAFE.value,
                algorithm=KeyExchangeAlgorithm.RSA_2048.value,
                sender_id="client_a",
                target_id="client_b",
                iv_hex=iv_in.hex(),
            ),
            ct_in,
        )
        fwd_hdr, fwd_ct, _ = recv_packet(sock_b)
        text_ack, _, _ = recv_packet(sock_a)
        self.assertEqual(fwd_hdr.mode, SecurityMode.SAFE.value)
        self.assertEqual(fwd_hdr.algorithm, KeyExchangeAlgorithm.KYBER_768.value)
        self.assertNotEqual(fwd_ct, ct_in)
        self.assertEqual(text_ack.packet_type, PacketType.ACK.value)
        self.assertEqual(text_ack.mode, SecurityMode.SAFE.value)
        self.assertEqual(aes.decrypt(fwd_ct, key_b, bytes.fromhex(fwd_hdr.iv_hex)), b"top secret tcp text")
        self.assertIn("[SAFE] client_a -> client_b: top secret tcp text", self.logs)

        # SAFE 3-chunk PDF re-encryption
        raw_chunks = [b"%PDF-1.7\n", b"encrypted body chunk\n", b"%%EOF"]
        expected_pdf = b"".join(raw_chunks)
        send_packet(
            sock_a,
            PacketHeader(
                packet_type=PacketType.PDF_START.value,
                mode=SecurityMode.SAFE.value,
                algorithm=KeyExchangeAlgorithm.RSA_2048.value,
                sender_id="client_a",
                target_id="client_b",
                total_chunks=len(raw_chunks),
                filename="secure_doc.pdf",
            ),
        )
        sender_cts: list[bytes] = []
        for idx, chunk in enumerate(raw_chunks):
            c_iv, c_ct = aes.encrypt(chunk, key_a)
            sender_cts.append(c_ct)
            send_packet(
                sock_a,
                PacketHeader(
                    packet_type=PacketType.PDF_CHUNK.value,
                    mode=SecurityMode.SAFE.value,
                    algorithm=KeyExchangeAlgorithm.RSA_2048.value,
                    sender_id="client_a",
                    target_id="client_b",
                    iv_hex=c_iv.hex(),
                    chunk_index=idx,
                    total_chunks=len(raw_chunks),
                    filename="secure_doc.pdf",
                ),
                c_ct,
            )
        send_packet(
            sock_a,
            PacketHeader(
                packet_type=PacketType.PDF_END.value,
                mode=SecurityMode.SAFE.value,
                algorithm=KeyExchangeAlgorithm.RSA_2048.value,
                sender_id="client_a",
                target_id="client_b",
                total_chunks=len(raw_chunks),
                filename="secure_doc.pdf",
            ),
        )

        pdf_start, _, _ = recv_packet(sock_b)
        self.assertEqual(pdf_start.mode, SecurityMode.SAFE.value)
        self.assertEqual(pdf_start.algorithm, KeyExchangeAlgorithm.KYBER_768.value)

        decrypted_chunks: list[bytes] = []
        for idx in range(len(raw_chunks)):
            c_hdr, c_ct, _ = recv_packet(sock_b)
            self.assertEqual(c_hdr.mode, SecurityMode.SAFE.value)
            self.assertEqual(c_hdr.algorithm, KeyExchangeAlgorithm.KYBER_768.value)
            self.assertNotEqual(c_ct, sender_cts[idx])
            decrypted_chunks.append(aes.decrypt(c_ct, key_b, bytes.fromhex(c_hdr.iv_hex)))
        pdf_end, _, _ = recv_packet(sock_b)
        pdf_ack, _, _ = recv_packet(sock_a)

        self.assertEqual(pdf_end.mode, SecurityMode.SAFE.value)
        self.assertEqual(pdf_ack.packet_type, PacketType.ACK.value)
        self.assertEqual(pdf_ack.mode, SecurityMode.SAFE.value)
        self.assertEqual(b"".join(decrypted_chunks), expected_pdf)
        self.assertEqual((self.received_dir / "secure_doc.pdf").read_bytes(), expected_pdf)

    def test_rejects_non_register_first_packet_and_cleans_up_on_disconnect(self) -> None:
        raw_sock = self._connect_raw()
        send_packet(
            raw_sock,
            PacketHeader(
                packet_type=PacketType.TEXT.value,
                sender_id="unregistered",
                target_id="SERVER",
            ),
            b"should fail",
        )
        err_hdr, _, _ = recv_packet(raw_sock)
        self.assertEqual(err_hdr.packet_type, PacketType.ERROR.value)
        raw_sock.close()

        sock_a = self._connect_and_register("client_a")
        sock_b = self._connect_and_register("client_b")
        self.assertEqual(self.server.sessions.count(), 2)

        sock_a.close()
        sock_b.close()

        deadline = time.monotonic() + 3.0
        while self.server.sessions.count() > 0 and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(self.server.sessions.count(), 0)


if __name__ == "__main__":
    unittest.main()
