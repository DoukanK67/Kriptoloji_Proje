"""Unit tests for Server.file_transfer.FileTransferHandler and filename sanitization."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from Crypto.interfaces import SymmetricCipher
from Server.file_transfer import FileTransferHandler, sanitize_filename
from Server.handshake import SERVER_SENDER_ID
from Server.registry import CryptoRegistry
from Server.session_manager import SessionManager
from protocol import (
    KeyExchangeAlgorithm,
    PacketHeader,
    PacketType,
    SecurityMode,
    recv_packet,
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


class TestFileTransferHandler(unittest.TestCase):
    """Verify UNSAFE, SAFE, mixed-mode, SERVER-target, and error PDF flows."""

    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.received_dir = Path(self._tmp_dir.name)
        self.logs: list[str] = []
        self.sessions = SessionManager(max_clients=4)
        self.registry = CryptoRegistry()
        self.registry.register_cipher("library", _TestAESCipher)
        self.handler = FileTransferHandler(
            self.sessions,
            self.registry,
            self.received_dir,
            aes_mode="library",
            log_fn=self.logs.append,
        )
        self.sock_a = _MemorySocket()
        self.sock_b = _MemorySocket()
        self.sessions.register_session("client_a", self.sock_a)  # type: ignore[arg-type]
        self.sessions.register_session("client_b", self.sock_b)  # type: ignore[arg-type]

    def tearDown(self) -> None:
        self._tmp_dir.cleanup()

    def _send_unsafe_pdf(self, filename: str, chunks: list[bytes], target_id: str = "client_b") -> None:
        total = len(chunks)
        self.assertTrue(
            self.handler.handle_packet(
                PacketHeader(
                    packet_type=PacketType.PDF_START.value,
                    mode=SecurityMode.UNSAFE.value,
                    sender_id="client_a",
                    target_id=target_id,
                    total_chunks=total,
                    filename=filename,
                ),
                b"",
                "client_a",
            )
        )
        for idx, chunk in enumerate(chunks):
            self.assertTrue(
                self.handler.handle_packet(
                    PacketHeader(
                        packet_type=PacketType.PDF_CHUNK.value,
                        mode=SecurityMode.UNSAFE.value,
                        sender_id="client_a",
                        target_id=target_id,
                        chunk_index=idx,
                        total_chunks=total,
                        filename=filename,
                    ),
                    chunk,
                    "client_a",
                )
            )
        self.assertTrue(
            self.handler.handle_packet(
                PacketHeader(
                    packet_type=PacketType.PDF_END.value,
                    mode=SecurityMode.UNSAFE.value,
                    sender_id="client_a",
                    target_id=target_id,
                    total_chunks=total,
                    filename=filename,
                ),
                b"",
                "client_a",
            )
        )

    def test_sanitize_filename_strips_traversal_and_rejects_invalid(self) -> None:
        self.assertEqual(sanitize_filename("../../evil/report.pdf"), "report.pdf")
        self.assertEqual(sanitize_filename(r"C:\secret\folder\notes.pdf"), "notes.pdf")
        for invalid in ("", "   ", ".", ".."):
            with self.assertRaises(ValueError):
                sanitize_filename(invalid)

    def test_unsafe_multipart_pdf_saves_to_disk_and_handles_name_collision(self) -> None:
        chunks = [b"%PDF-1.4\n", b"1 0 obj <<>> endobj\n", b"%%EOF"]
        expected = b"".join(chunks)

        self._send_unsafe_pdf("../report.pdf", chunks)
        self.assertEqual((self.received_dir / "report.pdf").read_bytes(), expected)

        start_hdr, _, _ = recv_packet(self.sock_b)  # type: ignore[arg-type]
        self.assertEqual(start_hdr.packet_type, PacketType.PDF_START.value)
        self.assertEqual(start_hdr.filename, "report.pdf")
        self.assertEqual(start_hdr.mode, SecurityMode.UNSAFE.value)

        received_chunks: list[bytes] = []
        for _ in range(3):
            c_hdr, c_payload, _ = recv_packet(self.sock_b)  # type: ignore[arg-type]
            self.assertEqual(c_hdr.packet_type, PacketType.PDF_CHUNK.value)
            received_chunks.append(c_payload)
        self.assertEqual(b"".join(received_chunks), expected)

        end_hdr, _, _ = recv_packet(self.sock_b)  # type: ignore[arg-type]
        self.assertEqual(end_hdr.packet_type, PacketType.PDF_END.value)

        ack_hdr, _, _ = recv_packet(self.sock_a)  # type: ignore[arg-type]
        self.assertEqual(ack_hdr.packet_type, PacketType.ACK.value)
        self.assertEqual(ack_hdr.mode, SecurityMode.UNSAFE.value)

        # Second transfer with same filename must produce report_1.pdf
        self._send_unsafe_pdf("report.pdf", chunks)
        self.assertEqual((self.received_dir / "report_1.pdf").read_bytes(), expected)

    def test_safe_multipart_pdf_decrypts_saves_plaintext_and_reencrypts_for_target(self) -> None:
        key_a = b"A" * 16
        key_b = b"B" * 16
        self.sessions.activate_session_key("client_a", KeyExchangeAlgorithm.RSA_2048.value, key_a)
        self.sessions.activate_session_key("client_b", KeyExchangeAlgorithm.KYBER_768.value, key_b)

        aes = _TestAESCipher()
        raw_chunks = [b"%PDF-1.7\n", b"secret-page-content\n", b"%%EOF"]
        expected = b"".join(raw_chunks)

        self.assertTrue(
            self.handler.handle_packet(
                PacketHeader(
                    packet_type=PacketType.PDF_START.value,
                    mode=SecurityMode.SAFE.value,
                    algorithm=KeyExchangeAlgorithm.RSA_2048.value,
                    sender_id="client_a",
                    target_id="client_b",
                    total_chunks=len(raw_chunks),
                    filename="secure.pdf",
                ),
                b"",
                "client_a",
            )
        )

        sender_ciphertexts: list[bytes] = []
        for idx, chunk in enumerate(raw_chunks):
            iv_in, ct_in = aes.encrypt(chunk, key_a)
            sender_ciphertexts.append(ct_in)
            self.assertTrue(
                self.handler.handle_packet(
                    PacketHeader(
                        packet_type=PacketType.PDF_CHUNK.value,
                        mode=SecurityMode.SAFE.value,
                        algorithm=KeyExchangeAlgorithm.RSA_2048.value,
                        sender_id="client_a",
                        target_id="client_b",
                        iv_hex=iv_in.hex(),
                        chunk_index=idx,
                        total_chunks=len(raw_chunks),
                        filename="secure.pdf",
                    ),
                    ct_in,
                    "client_a",
                )
            )

        self.assertTrue(
            self.handler.handle_packet(
                PacketHeader(
                    packet_type=PacketType.PDF_END.value,
                    mode=SecurityMode.SAFE.value,
                    algorithm=KeyExchangeAlgorithm.RSA_2048.value,
                    sender_id="client_a",
                    target_id="client_b",
                    total_chunks=len(raw_chunks),
                    filename="secure.pdf",
                ),
                b"",
                "client_a",
            )
        )

        self.assertEqual((self.received_dir / "secure.pdf").read_bytes(), expected)

        start_hdr, _, _ = recv_packet(self.sock_b)  # type: ignore[arg-type]
        self.assertEqual(start_hdr.mode, SecurityMode.SAFE.value)
        self.assertEqual(start_hdr.algorithm, KeyExchangeAlgorithm.KYBER_768.value)

        decrypted_at_target: list[bytes] = []
        for idx in range(len(raw_chunks)):
            c_hdr, c_ct, _ = recv_packet(self.sock_b)  # type: ignore[arg-type]
            self.assertEqual(c_hdr.mode, SecurityMode.SAFE.value)
            self.assertEqual(c_hdr.algorithm, KeyExchangeAlgorithm.KYBER_768.value)
            self.assertNotEqual(c_ct, sender_ciphertexts[idx])
            decrypted_at_target.append(aes.decrypt(c_ct, key_b, bytes.fromhex(c_hdr.iv_hex)))
        self.assertEqual(b"".join(decrypted_at_target), expected)

        end_hdr, _, _ = recv_packet(self.sock_b)  # type: ignore[arg-type]
        self.assertEqual(end_hdr.mode, SecurityMode.SAFE.value)
        self.assertEqual(end_hdr.algorithm, KeyExchangeAlgorithm.KYBER_768.value)

        ack_hdr, _, _ = recv_packet(self.sock_a)  # type: ignore[arg-type]
        self.assertEqual(ack_hdr.packet_type, PacketType.ACK.value)
        self.assertEqual(ack_hdr.mode, SecurityMode.SAFE.value)
        self.assertEqual(ack_hdr.algorithm, KeyExchangeAlgorithm.RSA_2048.value)

    def test_mixed_mode_safe_sender_to_unsafe_receiver_pdf(self) -> None:
        key_a = b"A" * 16
        self.sessions.activate_session_key("client_a", KeyExchangeAlgorithm.ECDH.value, key_a)
        iv_in, ct_in = _TestAESCipher().encrypt(b"mixed-pdf-bytes", key_a)

        self.assertTrue(
            self.handler.handle_packet(
                PacketHeader(
                    packet_type=PacketType.PDF_START.value,
                    mode=SecurityMode.SAFE.value,
                    algorithm=KeyExchangeAlgorithm.ECDH.value,
                    sender_id="client_a",
                    target_id="client_b",
                    total_chunks=1,
                    filename="mixed.pdf",
                ),
                b"",
                "client_a",
            )
        )
        self.assertTrue(
            self.handler.handle_packet(
                PacketHeader(
                    packet_type=PacketType.PDF_CHUNK.value,
                    mode=SecurityMode.SAFE.value,
                    algorithm=KeyExchangeAlgorithm.ECDH.value,
                    sender_id="client_a",
                    target_id="client_b",
                    iv_hex=iv_in.hex(),
                    chunk_index=0,
                    total_chunks=1,
                    filename="mixed.pdf",
                ),
                ct_in,
                "client_a",
            )
        )
        self.assertTrue(
            self.handler.handle_packet(
                PacketHeader(
                    packet_type=PacketType.PDF_END.value,
                    mode=SecurityMode.SAFE.value,
                    algorithm=KeyExchangeAlgorithm.ECDH.value,
                    sender_id="client_a",
                    target_id="client_b",
                    total_chunks=1,
                    filename="mixed.pdf",
                ),
                b"",
                "client_a",
            )
        )

        self.assertEqual((self.received_dir / "mixed.pdf").read_bytes(), b"mixed-pdf-bytes")
        start_hdr, _, _ = recv_packet(self.sock_b)  # type: ignore[arg-type]
        c_hdr, c_payload, _ = recv_packet(self.sock_b)  # type: ignore[arg-type]
        end_hdr, _, _ = recv_packet(self.sock_b)  # type: ignore[arg-type]
        self.assertEqual(start_hdr.mode, SecurityMode.UNSAFE.value)
        self.assertEqual(c_hdr.mode, SecurityMode.UNSAFE.value)
        self.assertEqual(c_hdr.iv_hex, "")
        self.assertEqual(c_payload, b"mixed-pdf-bytes")
        self.assertEqual(end_hdr.mode, SecurityMode.UNSAFE.value)

    def test_server_target_pdf_saves_without_forwarding(self) -> None:
        key_a = b"A" * 16
        self.sessions.activate_session_key("client_a", KeyExchangeAlgorithm.DH_2048.value, key_a)
        iv_in, ct_in = _TestAESCipher().encrypt(b"%PDF-server-only", key_a)

        self.assertTrue(
            self.handler.handle_packet(
                PacketHeader(
                    packet_type=PacketType.PDF_START.value,
                    mode=SecurityMode.SAFE.value,
                    algorithm=KeyExchangeAlgorithm.DH_2048.value,
                    sender_id="client_a",
                    target_id=SERVER_SENDER_ID,
                    total_chunks=1,
                    filename="server_only.pdf",
                ),
                b"",
                "client_a",
            )
        )
        self.assertTrue(
            self.handler.handle_packet(
                PacketHeader(
                    packet_type=PacketType.PDF_CHUNK.value,
                    mode=SecurityMode.SAFE.value,
                    algorithm=KeyExchangeAlgorithm.DH_2048.value,
                    sender_id="client_a",
                    target_id=SERVER_SENDER_ID,
                    iv_hex=iv_in.hex(),
                    chunk_index=0,
                    total_chunks=1,
                    filename="server_only.pdf",
                ),
                ct_in,
                "client_a",
            )
        )
        self.assertTrue(
            self.handler.handle_packet(
                PacketHeader(
                    packet_type=PacketType.PDF_END.value,
                    mode=SecurityMode.SAFE.value,
                    algorithm=KeyExchangeAlgorithm.DH_2048.value,
                    sender_id="client_a",
                    target_id=SERVER_SENDER_ID,
                    total_chunks=1,
                    filename="server_only.pdf",
                ),
                b"",
                "client_a",
            )
        )

        self.assertEqual((self.received_dir / "server_only.pdf").read_bytes(), b"%PDF-server-only")
        ack_hdr, _, _ = recv_packet(self.sock_a)  # type: ignore[arg-type]
        self.assertEqual(ack_hdr.packet_type, PacketType.ACK.value)
        self.assertEqual(ack_hdr.mode, SecurityMode.SAFE.value)
        self.assertEqual(self.sock_b.recv(1), b"")

    def test_error_paths_and_disconnect_cleanup(self) -> None:
        # PDF_CHUNK without PDF_START -> ERROR
        self.assertFalse(
            self.handler.handle_packet(
                PacketHeader(
                    packet_type=PacketType.PDF_CHUNK.value,
                    mode=SecurityMode.UNSAFE.value,
                    sender_id="client_a",
                    target_id="client_b",
                    chunk_index=0,
                ),
                b"orphan",
                "client_a",
            )
        )
        err1, _, _ = recv_packet(self.sock_a)  # type: ignore[arg-type]
        self.assertEqual(err1.packet_type, PacketType.ERROR.value)

        # SAFE PDF_START without active AES key -> ERROR
        self.assertFalse(
            self.handler.handle_packet(
                PacketHeader(
                    packet_type=PacketType.PDF_START.value,
                    mode=SecurityMode.SAFE.value,
                    algorithm=KeyExchangeAlgorithm.RSA_2048.value,
                    sender_id="client_a",
                    target_id="client_b",
                    total_chunks=1,
                    filename="nokey.pdf",
                ),
                b"",
                "client_a",
            )
        )
        err2, _, _ = recv_packet(self.sock_a)  # type: ignore[arg-type]
        self.assertEqual(err2.packet_type, PacketType.ERROR.value)

        # Invalid iv_hex on SAFE PDF_CHUNK -> ERROR and clears active transfer
        self.sessions.activate_session_key("client_a", KeyExchangeAlgorithm.RSA_2048.value, b"A" * 16)
        self.assertTrue(
            self.handler.handle_packet(
                PacketHeader(
                    packet_type=PacketType.PDF_START.value,
                    mode=SecurityMode.SAFE.value,
                    algorithm=KeyExchangeAlgorithm.RSA_2048.value,
                    sender_id="client_a",
                    target_id="client_b",
                    total_chunks=1,
                    filename="badiv.pdf",
                ),
                b"",
                "client_a",
            )
        )
        self.assertFalse(
            self.handler.handle_packet(
                PacketHeader(
                    packet_type=PacketType.PDF_CHUNK.value,
                    mode=SecurityMode.SAFE.value,
                    algorithm=KeyExchangeAlgorithm.RSA_2048.value,
                    sender_id="client_a",
                    target_id="client_b",
                    iv_hex="invalid",
                    chunk_index=0,
                    total_chunks=1,
                    filename="badiv.pdf",
                ),
                b"bad-ct",
                "client_a",
            )
        )
        err3, _, _ = recv_packet(self.sock_a)  # type: ignore[arg-type]
        self.assertEqual(err3.packet_type, PacketType.ERROR.value)

        # Transfer was cleared so PDF_END fails with ERROR
        self.assertFalse(
            self.handler.handle_packet(
                PacketHeader(
                    packet_type=PacketType.PDF_END.value,
                    mode=SecurityMode.SAFE.value,
                    algorithm=KeyExchangeAlgorithm.RSA_2048.value,
                    sender_id="client_a",
                    target_id="client_b",
                    total_chunks=1,
                    filename="badiv.pdf",
                ),
                b"",
                "client_a",
            )
        )
        err4, _, _ = recv_packet(self.sock_a)  # type: ignore[arg-type]
        self.assertEqual(err4.packet_type, PacketType.ERROR.value)

        # Incomplete PDF_END (missing chunks) -> ERROR
        self.assertTrue(
            self.handler.handle_packet(
                PacketHeader(
                    packet_type=PacketType.PDF_START.value,
                    mode=SecurityMode.SAFE.value,
                    algorithm=KeyExchangeAlgorithm.RSA_2048.value,
                    sender_id="client_a",
                    target_id="client_b",
                    total_chunks=2,
                    filename="incomplete.pdf",
                ),
                b"",
                "client_a",
            )
        )
        iv_in, ct_in = _TestAESCipher().encrypt(b"only-one-chunk", b"A" * 16)
        self.assertTrue(
            self.handler.handle_packet(
                PacketHeader(
                    packet_type=PacketType.PDF_CHUNK.value,
                    mode=SecurityMode.SAFE.value,
                    algorithm=KeyExchangeAlgorithm.RSA_2048.value,
                    sender_id="client_a",
                    target_id="client_b",
                    iv_hex=iv_in.hex(),
                    chunk_index=0,
                    total_chunks=2,
                    filename="incomplete.pdf",
                ),
                ct_in,
                "client_a",
            )
        )
        self.assertFalse(
            self.handler.handle_packet(
                PacketHeader(
                    packet_type=PacketType.PDF_END.value,
                    mode=SecurityMode.SAFE.value,
                    algorithm=KeyExchangeAlgorithm.RSA_2048.value,
                    sender_id="client_a",
                    target_id="client_b",
                    total_chunks=2,
                    filename="incomplete.pdf",
                ),
                b"",
                "client_a",
            )
        )
        err5, _, _ = recv_packet(self.sock_a)  # type: ignore[arg-type]
        self.assertEqual(err5.packet_type, PacketType.ERROR.value)

        # clear_sender_transfer drops abandoned partial upload
        self.assertTrue(
            self.handler.handle_packet(
                PacketHeader(
                    packet_type=PacketType.PDF_START.value,
                    mode=SecurityMode.SAFE.value,
                    algorithm=KeyExchangeAlgorithm.RSA_2048.value,
                    sender_id="client_a",
                    target_id="client_b",
                    total_chunks=1,
                    filename="abandoned.pdf",
                ),
                b"",
                "client_a",
            )
        )
        self.handler.clear_sender_transfer("client_a")
        self.assertFalse(
            self.handler.handle_packet(
                PacketHeader(
                    packet_type=PacketType.PDF_END.value,
                    mode=SecurityMode.SAFE.value,
                    algorithm=KeyExchangeAlgorithm.RSA_2048.value,
                    sender_id="client_a",
                    target_id="client_b",
                    total_chunks=1,
                    filename="abandoned.pdf",
                ),
                b"",
                "client_a",
            )
        )
        err6, _, _ = recv_packet(self.sock_a)  # type: ignore[arg-type]
        self.assertEqual(err6.packet_type, PacketType.ERROR.value)


if __name__ == "__main__":
    unittest.main()
