"""Server-side chunked PDF transfer tracking, disk storage, and forwarding."""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from Crypto.interfaces import SymmetricCipher
from Server.handshake import SERVER_SENDER_ID
from Server.registry import CryptoRegistry, CryptoUnavailableError
from Server.router import decrypt_session_payload, encrypt_for_session
from Server.session_manager import ClientSession, SessionManager
from protocol import (
    KeyExchangeAlgorithm,
    PacketHeader,
    PacketType,
    SecurityMode,
)

LogCallback = Callable[[str], None]


def sanitize_filename(filename: str) -> str:
    """Strip directory traversal segments and validate a safe transfer filename."""
    if not isinstance(filename, str):
        raise ValueError("filename must be a string")
    base = Path(filename.replace("\\", "/")).name.strip()
    if not base or base in {".", ".."}:
        raise ValueError("filename must be a valid non-empty file name")
    return base


@dataclass
class PendingPdfTransfer:
    """Tracks in-flight PDF chunks from one sender until PDF_END completes."""

    sender_id: str
    target_id: str
    filename: str
    mode: str
    total_chunks: int
    algorithm: str = KeyExchangeAlgorithm.NONE.value
    extra: dict = field(default_factory=dict)
    chunks: dict[int, bytes] = field(default_factory=dict)


class FileTransferHandler:
    """Handles PDF_START, PDF_CHUNK, and PDF_END frames on the Server."""

    def __init__(
        self,
        sessions: SessionManager,
        registry: CryptoRegistry,
        received_files_dir: Path,
        aes_mode: str = "library",
        log_fn: LogCallback = print,
    ) -> None:
        self._sessions = sessions
        self._registry = registry
        self._received_files_dir = Path(received_files_dir)
        self._aes_mode = aes_mode
        self._log = log_fn
        self._lock = threading.Lock()
        self._active_transfers: dict[str, PendingPdfTransfer] = {}

    def _get_cipher(self) -> SymmetricCipher:
        return self._registry.get_cipher(self._aes_mode)

    def _target_wire_mode(self, target: ClientSession | None) -> tuple[str, str]:
        if target is not None and target.mode == SecurityMode.SAFE.value and target.aes_key is not None:
            return SecurityMode.SAFE.value, target.algorithm
        return SecurityMode.UNSAFE.value, KeyExchangeAlgorithm.NONE.value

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

    def _send_ack(self, target_id: str, mode: str, algorithm: str, extra: dict | None = None) -> None:
        self._sessions.send_to_client(
            target_id,
            PacketHeader(
                packet_type=PacketType.ACK.value,
                mode=mode,
                algorithm=algorithm,
                sender_id=SERVER_SENDER_ID,
                target_id=target_id,
                extra=extra or {},
            ),
        )

    def _resolve_output_path(self, filename: str) -> Path:
        """Return a non-colliding file path under received_files_dir."""
        self._received_files_dir.mkdir(parents=True, exist_ok=True)
        candidate = self._received_files_dir / filename
        if not candidate.exists():
            return candidate
        stem = candidate.stem
        suffix = candidate.suffix
        counter = 1
        while True:
            numbered = self._received_files_dir / f"{stem}_{counter}{suffix}"
            if not numbered.exists():
                return numbered
            counter += 1

    def clear_sender_transfer(self, sender_id: str) -> None:
        """Discard any incomplete PDF transfer for a disconnected sender."""
        with self._lock:
            self._active_transfers.pop(sender_id, None)

    def handle_pdf_start(self, header: PacketHeader, sender_id: str) -> bool:
        """Initialize a chunked PDF transfer and notify the target recipient."""
        sender = self._sessions.get_session(sender_id)
        if sender is None:
            return False

        target_id = header.target_id.strip()
        if not target_id:
            self._send_error(sender_id, "target_id is required for PDF transfer")
            return False

        if target_id != SERVER_SENDER_ID and self._sessions.get_session(target_id) is None:
            self._send_error(sender_id, f"Target client '{target_id}' is not connected")
            return False

        try:
            safe_name = sanitize_filename(header.filename)
        except ValueError as exc:
            self._send_error(sender_id, str(exc))
            return False

        if header.total_chunks < 0:
            self._send_error(sender_id, "total_chunks cannot be negative")
            return False

        if header.mode == SecurityMode.SAFE.value and sender.aes_key is None:
            self._send_error(sender_id, f"Client '{sender_id}' has no active SAFE-mode AES key")
            return False

        algorithm = (
            sender.algorithm
            if header.mode == SecurityMode.SAFE.value
            else KeyExchangeAlgorithm.NONE.value
        )
        transfer = PendingPdfTransfer(
            sender_id=sender_id,
            target_id=target_id,
            filename=safe_name,
            mode=header.mode,
            total_chunks=header.total_chunks,
            algorithm=algorithm,
            extra=dict(header.extra),
        )
        with self._lock:
            self._active_transfers[sender_id] = transfer

        self._log(
            f"[{header.mode}] PDF_START {sender_id} -> {target_id}: "
            f"{safe_name} ({header.total_chunks} chunks)"
        )

        if target_id != SERVER_SENDER_ID:
            target = self._sessions.get_session(target_id)
            out_mode, out_alg = self._target_wire_mode(target)
            fwd_header = PacketHeader(
                packet_type=PacketType.PDF_START.value,
                mode=out_mode,
                algorithm=out_alg,
                sender_id=sender_id,
                target_id=target_id,
                total_chunks=header.total_chunks,
                filename=safe_name,
                extra=dict(header.extra),
            )
            self._sessions.send_to_client(target_id, fwd_header)
        return True

    def handle_pdf_chunk(self, header: PacketHeader, payload: bytes, sender_id: str) -> bool:
        """Buffer one PDF chunk on the Server (decrypting in SAFE mode) and forward it."""
        sender = self._sessions.get_session(sender_id)
        if sender is None:
            return False

        with self._lock:
            transfer = self._active_transfers.get(sender_id)
        if transfer is None:
            self._send_error(sender_id, "No active PDF transfer; send PDF_START first")
            return False

        if header.chunk_index < 0:
            self._send_error(sender_id, "chunk_index cannot be negative")
            return False

        if header.mode != transfer.mode:
            self._send_error(
                sender_id,
                f"Chunk mode mismatch: expected '{transfer.mode}', got '{header.mode}'",
            )
            return False

        try:
            plaintext_chunk = decrypt_session_payload(sender, header, payload, self._get_cipher)
        except (CryptoUnavailableError, ValueError) as exc:
            self.clear_sender_transfer(sender_id)
            self._send_error(sender_id, f"Failed to decrypt PDF chunk: {exc}")
            return False

        with self._lock:
            transfer.chunks[header.chunk_index] = plaintext_chunk

        if transfer.target_id != SERVER_SENDER_ID:
            target = self._sessions.get_session(transfer.target_id)
            if target is not None:
                try:
                    out_mode, out_alg, out_iv_hex, out_payload = encrypt_for_session(
                        target,
                        plaintext_chunk,
                        self._get_cipher,
                    )
                except (CryptoUnavailableError, ValueError) as exc:
                    self.clear_sender_transfer(sender_id)
                    self._send_error(
                        sender_id,
                        f"Failed to encrypt PDF chunk for '{transfer.target_id}': {exc}",
                    )
                    return False

                fwd_header = PacketHeader(
                    packet_type=PacketType.PDF_CHUNK.value,
                    mode=out_mode,
                    algorithm=out_alg,
                    sender_id=sender_id,
                    target_id=transfer.target_id,
                    iv_hex=out_iv_hex,
                    chunk_index=header.chunk_index,
                    total_chunks=transfer.total_chunks,
                    filename=transfer.filename,
                )
                self._sessions.send_to_client(transfer.target_id, fwd_header, out_payload)
        return True

    def handle_pdf_end(self, header: PacketHeader, sender_id: str) -> bool:
        """Assemble received PDF chunks, save to disk, notify target, and send ACK."""
        with self._lock:
            transfer = self._active_transfers.pop(sender_id, None)
        if transfer is None:
            self._send_error(sender_id, "No active PDF transfer to finalize")
            return False

        if transfer.total_chunks > 0 and len(transfer.chunks) != transfer.total_chunks:
            self._send_error(
                sender_id,
                f"Incomplete PDF transfer: expected {transfer.total_chunks} chunks, got {len(transfer.chunks)}",
            )
            return False

        ordered_bytes = b"".join(transfer.chunks[idx] for idx in sorted(transfer.chunks.keys()))
        saved_path = self._resolve_output_path(transfer.filename)
        saved_path.write_bytes(ordered_bytes)
        self._log(
            f"[{transfer.mode}] PDF saved ({len(ordered_bytes)} bytes): {saved_path.as_posix()}"
        )

        if transfer.target_id != SERVER_SENDER_ID:
            target = self._sessions.get_session(transfer.target_id)
            if target is not None:
                out_mode, out_alg = self._target_wire_mode(target)
                end_header = PacketHeader(
                    packet_type=PacketType.PDF_END.value,
                    mode=out_mode,
                    algorithm=out_alg,
                    sender_id=sender_id,
                    target_id=transfer.target_id,
                    total_chunks=len(transfer.chunks),
                    filename=transfer.filename,
                    extra=dict(header.extra),
                )
                self._sessions.send_to_client(transfer.target_id, end_header)

        self._send_ack(
            sender_id,
            transfer.mode,
            transfer.algorithm,
            extra={"saved_path": saved_path.as_posix(), "bytes": len(ordered_bytes)},
        )
        return True

    def handle_packet(self, header: PacketHeader, payload: bytes, sender_id: str) -> bool:
        """Dispatch PDF_START, PDF_CHUNK, and PDF_END frames."""
        if header.packet_type == PacketType.PDF_START.value:
            return self.handle_pdf_start(header, sender_id)
        if header.packet_type == PacketType.PDF_CHUNK.value:
            return self.handle_pdf_chunk(header, payload, sender_id)
        if header.packet_type == PacketType.PDF_END.value:
            return self.handle_pdf_end(header, sender_id)
        self._send_error(sender_id, f"Unsupported PDF packet type: {header.packet_type}")
        return False
