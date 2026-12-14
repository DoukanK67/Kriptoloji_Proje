"""Thread-safe registry for active client connections and session metadata."""

from __future__ import annotations

import socket
import threading
from dataclasses import dataclass, field

from Crypto.interfaces import KeyExchangeProvider
from protocol import KeyExchangeAlgorithm, SecurityMode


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
