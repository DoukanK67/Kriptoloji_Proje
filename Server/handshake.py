"""Server-side client registration and key-exchange handshake handler."""

from __future__ import annotations

import socket

from Server.registry import CryptoRegistry, CryptoUnavailableError
from Server.session_manager import ClientSession, SessionError, SessionManager
from protocol import (
    KeyExchangeAlgorithm,
    PacketHeader,
    PacketType,
    SecurityMode,
    send_packet,
)

SERVER_SENDER_ID = "SERVER"


class HandshakeHandler:
    """Processes REGISTER and Server-first SAFE handshake packets."""

    def __init__(self, sessions: SessionManager, registry: CryptoRegistry) -> None:
        self._sessions = sessions
        self._registry = registry

    def _send_error(
        self,
        target_id: str,
        reason: str,
        sock: socket.socket | None = None,
    ) -> None:
        """Send an ERROR packet either via SessionManager or a raw pre-register socket."""
        err_header = PacketHeader(
            packet_type=PacketType.ERROR.value,
            sender_id=SERVER_SENDER_ID,
            target_id=target_id,
            extra={"reason": reason},
        )
        if sock is not None:
            send_packet(sock, err_header)
            return
        self._sessions.send_to_client(target_id, err_header)

    def handle_register(
        self,
        header: PacketHeader,
        sock: socket.socket,
        address: tuple[str, int] | str = ("", 0),
    ) -> ClientSession | None:
        """Register a new client connection and reply with REGISTER_ACK or ERROR."""
        try:
            session = self._sessions.register_session(header.sender_id, sock, address)
        except SessionError as exc:
            self._send_error(header.sender_id, str(exc), sock=sock)
            return None

        ack_header = PacketHeader(
            packet_type=PacketType.REGISTER_ACK.value,
            sender_id=SERVER_SENDER_ID,
            target_id=session.client_id,
            extra={"online_clients": self._sessions.list_clients()},
        )
        self._sessions.send_to_client(session.client_id, ack_header)
        return session

    def handle_handshake_init(self, header: PacketHeader, client_id: str) -> bool:
        """Handle HANDSHAKE_INIT: reset to UNSAFE or send Server public key bytes."""
        if self._sessions.get_session(client_id) is None:
            return False

        if header.mode == SecurityMode.UNSAFE.value:
            self._sessions.clear_crypto_state(client_id)
            ack_header = PacketHeader(
                packet_type=PacketType.ACK.value,
                mode=SecurityMode.UNSAFE.value,
                algorithm=KeyExchangeAlgorithm.NONE.value,
                sender_id=SERVER_SENDER_ID,
                target_id=client_id,
            )
            self._sessions.send_to_client(client_id, ack_header)
            return True

        try:
            provider = self._registry.create_kex(header.algorithm)
        except (CryptoUnavailableError, ValueError) as exc:
            self._send_error(client_id, str(exc))
            return False

        server_public_bytes = provider.server_initiate()
        self._sessions.set_pending_kex(client_id, header.algorithm, provider)

        resp_header = PacketHeader(
            packet_type=PacketType.HANDSHAKE_RESPONSE.value,
            mode=SecurityMode.SAFE.value,
            algorithm=header.algorithm,
            sender_id=SERVER_SENDER_ID,
            target_id=client_id,
        )
        self._sessions.send_to_client(client_id, resp_header, server_public_bytes)
        return True

    def handle_handshake_complete(
        self,
        header: PacketHeader,
        payload: bytes,
        client_id: str,
    ) -> bool:
        """Finalize SAFE handshake with client payload, activate AES key, and send ACK."""
        session = self._sessions.get_session(client_id)
        if session is None:
            return False

        if session.pending_kex is None:
            self._send_error(
                client_id,
                "No pending handshake; send HANDSHAKE_INIT first",
            )
            return False

        if header.algorithm != session.algorithm:
            self._sessions.clear_crypto_state(client_id)
            self._send_error(
                client_id,
                f"Algorithm mismatch: expected '{session.algorithm}', got '{header.algorithm}'",
            )
            return False

        try:
            aes_key = session.pending_kex.server_finalize(payload)
            self._sessions.activate_session_key(client_id, session.algorithm, aes_key)
        except Exception as exc:
            self._sessions.clear_crypto_state(client_id)
            self._send_error(client_id, f"Handshake finalization failed: {exc}")
            return False

        ack_header = PacketHeader(
            packet_type=PacketType.ACK.value,
            mode=SecurityMode.SAFE.value,
            algorithm=session.algorithm,
            sender_id=SERVER_SENDER_ID,
            target_id=client_id,
        )
        self._sessions.send_to_client(client_id, ack_header)
        return True

    def handle_packet(self, header: PacketHeader, payload: bytes, client_id: str) -> bool:
        """Dispatch registered client handshake packets to the matching handler."""
        if header.packet_type == PacketType.HANDSHAKE_INIT.value:
            return self.handle_handshake_init(header, client_id)
        if header.packet_type == PacketType.HANDSHAKE_COMPLETE.value:
            return self.handle_handshake_complete(header, payload, client_id)
        self._send_error(client_id, f"Unsupported handshake packet: {header.packet_type}")
        return False
