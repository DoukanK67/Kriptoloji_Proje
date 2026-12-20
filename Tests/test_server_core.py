"""Unit tests for core Server modules: ServerConfig, SessionManager, and CryptoRegistry."""

from __future__ import annotations

import threading
import unittest
from pathlib import Path

from Crypto.interfaces import KeyExchangeProvider, SymmetricCipher
from Server.config import ServerConfig
from Server.registry import CryptoRegistry, CryptoUnavailableError
from Server.session_manager import SessionError, SessionManager
from protocol import (
    KeyExchangeAlgorithm,
    PacketHeader,
    PacketType,
    SecurityMode,
    recv_packet,
)


class _MemorySocket:
    """Thread-safe in-memory socket stub supporting partial reads without OS loopback."""

    def __init__(self) -> None:
        self._buffer = bytearray()
        self._lock = threading.Lock()

    def sendall(self, data: bytes) -> None:
        with self._lock:
            self._buffer.extend(data)

    def recv(self, num_bytes: int) -> bytes:
        with self._lock:
            if not self._buffer:
                return b""
            take = min(num_bytes, len(self._buffer))
            chunk = bytes(self._buffer[:take])
            del self._buffer[:take]
            return chunk


class _StubKex(KeyExchangeProvider):
    """Minimal KeyExchangeProvider stub for registry and session tests."""

    algorithm_name = KeyExchangeAlgorithm.RSA_2048.value

    def server_initiate(self) -> bytes:
        return b"server-pub"

    def client_respond(self, server_public_bytes: bytes) -> tuple[bytes, bytes]:
        return b"client-ct", b"k" * 16

    def server_finalize(self, client_response_bytes: bytes) -> bytes:
        return b"k" * 16


class _StubCipher(SymmetricCipher):
    """Minimal SymmetricCipher stub for registry tests."""

    cipher_name = "STUB-AES"

    def encrypt(self, plaintext: bytes, key: bytes, iv: bytes | None = None) -> tuple[bytes, bytes]:
        used_iv = iv if iv is not None else b"i" * 16
        return used_iv, plaintext

    def decrypt(self, ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
        return ciphertext


class TestServerConfig(unittest.TestCase):
    """Verify ServerConfig defaults and parameter validation."""

    def test_defaults_and_path_normalization(self) -> None:
        cfg = ServerConfig(received_files_dir="custom/files")  # type: ignore[arg-type]
        self.assertEqual(cfg.host, "0.0.0.0")
        self.assertEqual(cfg.port, 5050)
        self.assertEqual(cfg.received_files_dir, Path("custom/files"))
        self.assertEqual(cfg.aes_mode, "library")

    def test_rejects_invalid_configuration_values(self) -> None:
        with self.assertRaises(ValueError):
            ServerConfig(host="   ")
        with self.assertRaises(ValueError):
            ServerConfig(port=70000)
        with self.assertRaises(ValueError):
            ServerConfig(port=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            ServerConfig(max_clients=0)
        with self.assertRaises(ValueError):
            ServerConfig(socket_timeout=-1.0)
        with self.assertRaises(ValueError):
            ServerConfig(aes_mode="ecb")


class TestSessionManager(unittest.TestCase):
    """Verify client registration, crypto state transitions, and locked sends."""

    def test_register_list_remove_and_capacity(self) -> None:
        mgr = SessionManager(max_clients=2)
        mgr.register_session("client_b", _MemorySocket())  # type: ignore[arg-type]
        mgr.register_session("client_a", _MemorySocket())  # type: ignore[arg-type]

        self.assertEqual(mgr.count(), 2)
        self.assertEqual(mgr.list_clients(), ["client_a", "client_b"])

        with self.assertRaises(SessionError):
            mgr.register_session("client_a", _MemorySocket())  # type: ignore[arg-type]
        with self.assertRaises(SessionError):
            mgr.register_session("client_c", _MemorySocket())  # type: ignore[arg-type]
        with self.assertRaises(SessionError):
            mgr.register_session("   ", _MemorySocket())  # type: ignore[arg-type]

        removed = mgr.remove_session("client_a")
        self.assertIsNotNone(removed)
        self.assertEqual(mgr.count(), 1)

    def test_crypto_state_lifecycle(self) -> None:
        mgr = SessionManager()
        mgr.register_session("client_1", _MemorySocket())  # type: ignore[arg-type]

        session = mgr.set_pending_kex("client_1", KeyExchangeAlgorithm.RSA_2048.value, _StubKex())
        self.assertEqual(session.mode, SecurityMode.UNSAFE.value)
        self.assertIsNotNone(session.pending_kex)
        self.assertIsNone(session.aes_key)

        with self.assertRaises(ValueError):
            mgr.activate_session_key("client_1", KeyExchangeAlgorithm.RSA_2048.value, b"short")

        mgr.activate_session_key("client_1", KeyExchangeAlgorithm.RSA_2048.value, b"k" * 16)
        self.assertEqual(session.mode, SecurityMode.SAFE.value)
        self.assertEqual(session.aes_key, b"k" * 16)
        self.assertIsNone(session.pending_kex)

        mgr.clear_crypto_state("client_1")
        self.assertEqual(session.mode, SecurityMode.UNSAFE.value)
        self.assertEqual(session.algorithm, KeyExchangeAlgorithm.NONE.value)
        self.assertIsNone(session.aes_key)

    def test_concurrent_send_to_client_keeps_frames_intact(self) -> None:
        mgr = SessionManager()
        sock = _MemorySocket()
        mgr.register_session("client_1", sock)  # type: ignore[arg-type]

        def send_batch(prefix: str) -> None:
            for idx in range(5):
                hdr = PacketHeader(
                    packet_type=PacketType.TEXT.value,
                    sender_id=prefix,
                    target_id="client_1",
                )
                mgr.send_to_client("client_1", hdr, f"{prefix}-{idx}".encode("utf-8"))

        t1 = threading.Thread(target=send_batch, args=("A",))
        t2 = threading.Thread(target=send_batch, args=("B",))
        t1.start()
        t2.start()
        t1.join()
        t2.join()

        received_payloads: list[bytes] = []
        for _ in range(10):
            _, payload, _ = recv_packet(sock)  # type: ignore[arg-type]
            received_payloads.append(payload)

        self.assertEqual(len(received_payloads), 10)
        self.assertEqual(
            sorted(received_payloads),
            sorted([f"A-{i}".encode("utf-8") for i in range(5)] + [f"B-{i}".encode("utf-8") for i in range(5)]),
        )


class TestCryptoRegistry(unittest.TestCase):
    """Verify CryptoRegistry discovery, custom registration, and error handling."""

    def test_empty_registry_raises_unavailable_error(self) -> None:
        reg = CryptoRegistry.create_default(load_builtins=False)
        self.assertEqual(reg.available_kex_algorithms(), [])
        self.assertEqual(reg.available_aes_modes(), [])

        with self.assertRaises(CryptoUnavailableError):
            reg.create_kex(KeyExchangeAlgorithm.RSA_2048.value)
        with self.assertRaises(CryptoUnavailableError):
            reg.get_cipher("library")

    def test_register_and_instantiate_providers(self) -> None:
        reg = CryptoRegistry()
        reg.register_kex(KeyExchangeAlgorithm.RSA_2048.value, _StubKex)
        reg.register_cipher("manual", _StubCipher)

        kex_a = reg.create_kex(KeyExchangeAlgorithm.RSA_2048.value)
        kex_b = reg.create_kex(KeyExchangeAlgorithm.RSA_2048.value)
        self.assertIsInstance(kex_a, _StubKex)
        self.assertIsNot(kex_a, kex_b)
        self.assertIsInstance(reg.get_cipher("manual"), _StubCipher)

        with self.assertRaises(ValueError):
            reg.register_kex(KeyExchangeAlgorithm.NONE.value, _StubKex)
        with self.assertRaises(ValueError):
            reg.register_cipher("ecb", _StubCipher)


if __name__ == "__main__":
    unittest.main()
