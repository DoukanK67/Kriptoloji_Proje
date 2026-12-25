"""Text message routing with Server-side display and per-session AES re-encryption."""

from __future__ import annotations

from collections.abc import Callable

from Crypto.interfaces import SymmetricCipher
from Server.handshake import SERVER_SENDER_ID
from Server.registry import CryptoRegistry, CryptoUnavailableError
from Server.session_manager import ClientSession, SessionManager
from protocol import (
    AES_IV_SIZE,
    KeyExchangeAlgorithm,
    PacketHeader,
    PacketType,
    SecurityMode,
)

LogCallback = Callable[[str], None]


def parse_iv_hex(iv_hex: str) -> bytes:
    """Decode and validate a 16-byte AES-CBC IV encoded as a hex string."""
    if not isinstance(iv_hex, str) or not iv_hex.strip():
        raise ValueError("Missing iv_hex for SAFE-mode payload")
    try:
        iv = bytes.fromhex(iv_hex.strip())
    except ValueError as exc:
        raise ValueError(f"Malformed iv_hex: {exc}") from exc
    if len(iv) != AES_IV_SIZE:
        raise ValueError(f"IV must be {AES_IV_SIZE} bytes, got {len(iv)}")
    return iv


def decrypt_session_payload(
    session: ClientSession,
    header: PacketHeader,
    payload: bytes,
    cipher_factory: Callable[[], SymmetricCipher],
) -> bytes:
    """Return plaintext payload bytes for either UNSAFE or SAFE incoming frames."""
    if header.mode == SecurityMode.UNSAFE.value:
        return payload
    if session.aes_key is None:
        raise ValueError(f"Client '{session.client_id}' has no active SAFE-mode AES key")
    iv = parse_iv_hex(header.iv_hex)
    cipher = cipher_factory()
    return cipher.decrypt(payload, session.aes_key, iv)


def encrypt_for_session(
    target: ClientSession,
    plaintext: bytes,
    cipher_factory: Callable[[], SymmetricCipher],
) -> tuple[str, str, str, bytes]:
    """Encode payload for `target` according to its active session security mode.

    Returns:
        (mode, algorithm, iv_hex, wire_payload)
    """
    if target.mode == SecurityMode.SAFE.value and target.aes_key is not None:
        cipher = cipher_factory()
        iv, ciphertext = cipher.encrypt(plaintext, target.aes_key)
        return SecurityMode.SAFE.value, target.algorithm, iv.hex(), ciphertext
    return SecurityMode.UNSAFE.value, KeyExchangeAlgorithm.NONE.value, "", plaintext


class MessageRouter:
    """Routes TEXT packets between clients via Server decrypt, log, and re-encrypt."""

    def __init__(
        self,
        sessions: SessionManager,
        registry: CryptoRegistry,
        aes_mode: str = "library",
        log_fn: LogCallback = print,
    ) -> None:
        self._sessions = sessions
        self._registry = registry
        self._aes_mode = aes_mode
        self._log = log_fn

    def _get_cipher(self) -> SymmetricCipher:
        return self._registry.get_cipher(self._aes_mode)

    def _send_error(self, target_id: str, reason: str) -> None:
        self._sessions.send_to_client(
            target_id,
            PacketHeader(
                packet_type=PacketType.ERROR.value,
                sender_id=SERVER_SENDER_ID,
                target_id=target_id,
                extra={"reason": reason},
            ),
        )

    def _send_ack(self, target_id: str, mode: str, algorithm: str) -> None:
        self._sessions.send_to_client(
            target_id,
            PacketHeader(
                packet_type=PacketType.ACK.value,
                mode=mode,
                algorithm=algorithm,
                sender_id=SERVER_SENDER_ID,
                target_id=target_id,
            ),
        )

    def handle_text(self, header: PacketHeader, payload: bytes, sender_id: str) -> bool:
        """Process an incoming TEXT frame, display it on Server, and forward to target."""
        sender = self._sessions.get_session(sender_id)
        if sender is None:
            return False

        target_id = header.target_id.strip()
        if not target_id:
            self._send_error(sender_id, "target_id is required for TEXT messages")
            return False

        try:
            plaintext = decrypt_session_payload(sender, header, payload, self._get_cipher)
        except (CryptoUnavailableError, ValueError) as exc:
            self._send_error(sender_id, f"Failed to process TEXT payload: {exc}")
            return False

        text_preview = plaintext.decode("utf-8", errors="replace")
        self._log(f"[{header.mode}] {sender_id} -> {target_id}: {text_preview}")

        if target_id == SERVER_SENDER_ID:
            self._send_ack(sender_id, header.mode, sender.algorithm)
            return True

        target = self._sessions.get_session(target_id)
        if target is None:
            self._send_error(sender_id, f"Target client '{target_id}' is not connected")
            return False

        try:
            out_mode, out_alg, out_iv_hex, out_payload = encrypt_for_session(
                target,
                plaintext,
                self._get_cipher,
            )
        except (CryptoUnavailableError, ValueError) as exc:
            self._send_error(sender_id, f"Failed to encrypt TEXT for '{target_id}': {exc}")
            return False

        forward_header = PacketHeader(
            packet_type=PacketType.TEXT.value,
            mode=out_mode,
            algorithm=out_alg,
            sender_id=sender_id,
            target_id=target_id,
            iv_hex=out_iv_hex,
            extra=dict(header.extra),
        )
        self._sessions.send_to_client(target_id, forward_header, out_payload)
        self._send_ack(sender_id, header.mode, sender.algorithm)
        return True
