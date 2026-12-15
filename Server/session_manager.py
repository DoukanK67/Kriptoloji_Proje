"""Thread-safe registry for active client connections and session metadata."""

from __future__ import annotations

import socket
import threading
from dataclasses import dataclass, field

from Crypto.interfaces import KeyExchangeProvider, validate_aes_inputs
from protocol import KeyExchangeAlgorithm, PacketHeader, SecurityMode, send_packet


class SessionError(ValueError):
    """Raised when a client session operation violates session registry rules."""


@dataclass
class ClientSession:
    """Tracks a connected client socket and its active cryptographic state."""

    client_id: str
    sock: socket.socket
    address: tuple[str, int] | str = ("", 0)
    send_lock: threading.Lock = field(default_factory=threading.Lock)
    mode: str = SecurityMode.UNSAFE.value
    algorithm: str = KeyExchangeAlgorithm.NONE.value
    aes_key: bytes | None = None
    pending_kex: KeyExchangeProvider | None = None


class SessionManager:
    """Thread-safe container managing connected ClientSession instances."""

    def __init__(self, max_clients: int = 16) -> None:
        if max_clients < 1:
            raise ValueError("max_clients must be at least 1")
        self._max_clients = max_clients
        self._lock = threading.RLock()
        self._sessions: dict[str, ClientSession] = {}

    def register_session(
        self,
        client_id: str,
        sock: socket.socket,
        address: tuple[str, int] | str = ("", 0),
    ) -> ClientSession:
        """Register a newly connected client or raise SessionError on conflict/limit."""
        normalized_id = client_id.strip() if isinstance(client_id, str) else ""
        if not normalized_id:
            raise SessionError("client_id must be a non-empty string")

        with self._lock:
            if normalized_id in self._sessions:
                raise SessionError(f"Client '{normalized_id}' is already connected")
            if len(self._sessions) >= self._max_clients:
                raise SessionError(f"Server client limit ({self._max_clients}) reached")
            session = ClientSession(client_id=normalized_id, sock=sock, address=address)
            self._sessions[normalized_id] = session
            return session

    def remove_session(self, client_id: str) -> ClientSession | None:
        """Remove and return the session for `client_id` if present."""
        with self._lock:
            return self._sessions.pop(client_id, None)

    def get_session(self, client_id: str) -> ClientSession | None:
        """Return the active ClientSession for `client_id`, or None if offline."""
        with self._lock:
            return self._sessions.get(client_id)

    def list_clients(self) -> list[str]:
        """Return a sorted snapshot of currently connected client IDs."""
        with self._lock:
            return sorted(self._sessions.keys())

    def count(self) -> int:
        """Return the number of currently registered client sessions."""
        with self._lock:
            return len(self._sessions)

    def _require_session(self, client_id: str) -> ClientSession:
        """Look up an active session under the registry lock or raise SessionError."""
        session = self._sessions.get(client_id)
        if session is None:
            raise SessionError(f"Client '{client_id}' is not connected")
        return session

    def set_pending_kex(
        self,
        client_id: str,
        algorithm: str,
        provider: KeyExchangeProvider,
    ) -> ClientSession:
        """Store an in-progress key exchange provider until handshake finishes."""
        if not isinstance(provider, KeyExchangeProvider):
            raise TypeError("provider must implement KeyExchangeProvider")
        with self._lock:
            session = self._require_session(client_id)
            session.mode = SecurityMode.UNSAFE.value
            session.algorithm = algorithm
            session.aes_key = None
            session.pending_kex = provider
            return session

    def activate_session_key(
        self,
        client_id: str,
        algorithm: str,
        aes_key: bytes,
    ) -> ClientSession:
        """Switch a client session into SAFE mode with its negotiated AES-128 key."""
        validate_aes_inputs(aes_key)
        with self._lock:
            session = self._require_session(client_id)
            session.mode = SecurityMode.SAFE.value
            session.algorithm = algorithm
            session.aes_key = bytes(aes_key)
            session.pending_kex = None
            return session

    def clear_crypto_state(self, client_id: str) -> ClientSession:
        """Reset a client session back to UNSAFE mode without an active AES key."""
        with self._lock:
            session = self._require_session(client_id)
            session.mode = SecurityMode.UNSAFE.value
            session.algorithm = KeyExchangeAlgorithm.NONE.value
            session.aes_key = None
            session.pending_kex = None
            return session

    def send_to_client(
        self,
        client_id: str,
        header: PacketHeader,
        payload: bytes = b"",
    ) -> int:
        """Send one complete frame to `client_id` serialized by its send_lock."""
        with self._lock:
            session = self._require_session(client_id)
        with session.send_lock:
            return send_packet(session.sock, header, payload)
